// Turns a scan report into a cryptographic bill of materials: CycloneDX 1.6 (ECMA-424).
// Used by the page and by bin/qguard.mjs; python/qguard/cbom.py writes the same document.

const ML_KEM = { 512: 1, 768: 3, 1024: 5 };       // NIST security categories, FIPS 203 and 204
const ML_DSA = { 44: 2, 65: 3, 87: 5 };
const HASHES = { MD5: ['MD5', 0], SHA: ['SHA-1', 0], SHA256: ['SHA-256', 2], SHA384: ['SHA-384', 4] };
const unique = (refs) => [...new Set(refs)];

class Bom {
  components = new Map();
  dependencies = [];

  add(ref, name, cryptoProperties, weak = '', extra = {}) {
    if (!this.components.has(ref)) {
      const component = { type: 'cryptographic-asset', 'bom-ref': ref, name, ...extra, cryptoProperties };
      if (weak) component.properties = [{ name: 'qguard:weak', value: weak }];
      this.components.set(ref, component);
    }
    return ref;
  }
  /** `level` is the NIST category: 0 for none, null when NIST has not rated the algorithm. */
  algorithm(primitive, name, level = null, parameter = null, weak = '') {
    const algorithmProperties = { primitive };
    if (parameter) algorithmProperties.parameterSetIdentifier = parameter;
    if (level !== null) algorithmProperties.nistQuantumSecurityLevel = level;
    return this.add(`algorithm/${primitive}/${name}`, name, { assetType: 'algorithm', algorithmProperties }, weak);
  }
  keyExchange(name, kind, weak = '') {
    if (kind === 'classical') return this.algorithm('key-agree', name, 0, null, weak);
    const size = /ml-?kem-?(512|768|1024)/i.exec(name)?.[1] ?? null;
    return this.algorithm(kind === 'pq' ? 'kem' : 'combiner', name, ML_KEM[size] ?? null, size, weak);
  }
  signature(name, postQuantum, weak = '') {
    const size = /ml-?dsa-?(44|65|87)/i.exec(name)?.[1] ?? null;
    return this.algorithm('signature', name, postQuantum ? ML_DSA[size] ?? null : 0, size, weak);
  }
  cipher(name, bits, weak = '') {
    const primitive = /gcm|ccm|poly1305/i.test(name) ? 'ae' : /rc4|arcfour|chacha/i.test(name) ? 'stream-cipher' : 'block-cipher';
    return this.algorithm(primitive, name, weak ? 0 : bits >= 256 ? 5 : bits >= 192 ? 3 : bits >= 128 ? 1 : 0, null, weak);
  }
  suite(cipher, version) {
    const algorithms = [];
    if (version !== 'TLS 1.3') algorithms.push(this.algorithm(cipher.kex.startsWith('RSA') ? 'pke' : 'key-agree', cipher.kex, 0));
    algorithms.push(this.cipher(cipher.encryption.replaceAll('_', '-'), cipher.key_bits, cipher.weak.join(', ')));
    const hash = HASHES[/_(MD5|SHA\d*)$/.exec(cipher.name)?.[1]];
    if (hash) algorithms.push(this.algorithm('hash', ...hash));
    return { name: cipher.name, algorithms, identifiers: ['0x' + cipher.id.slice(2, 4), '0x' + cipher.id.slice(4, 6)] };
  }
  certificate(cert) {
    const name = cert.subject_cn || cert.subject || 'certificate';
    const kind = cert.key_type + (cert.key_type === 'RSA' && cert.key_bits ? `-${cert.key_bits}` : '');
    const key = { type: 'public-key', algorithmRef: this.signature(kind, cert.key_post_quantum) };
    if (cert.key_bits) key.size = cert.key_bits;
    const keyRef = this.add(`key/${cert.sha256}`, `${name} public key`, { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: key });
    const signed = this.signature(cert.signature_algorithm, cert.signature_post_quantum), ref = `certificate/${cert.sha256}`;
    if (!this.components.has(ref)) {
      this.depends(ref, [signed, keyRef]);
      this.depends(keyRef, [key.algorithmRef]);
    }
    return this.add(ref, name, { assetType: 'certificate', certificateProperties: {
      subjectName: cert.subject, issuerName: cert.issuer, notValidBefore: cert.not_before, notValidAfter: cert.not_after,
      signatureAlgorithmRef: signed, subjectPublicKeyRef: keyRef, certificateFormat: 'X.509',
    } }, '', { hashes: [{ alg: 'SHA-256', content: cert.sha256 }] });
  }
  protocol(target, name, type, version, uses, extra = {}) {
    const refs = unique(uses), protocolProperties = { type, version, ...extra };
    if (refs.length) protocolProperties.cryptoRefArray = refs;
    const ref = this.add(`protocol/${target}/${name}`, name, { assetType: 'protocol', protocolProperties });
    this.depends(ref, [...refs, ...(extra.cipherSuites ?? []).flatMap((s) => s.algorithms)]);
    return ref;
  }
  depends(ref, on) { this.dependencies.push({ ref, dependsOn: unique(on) }); }
}

function tls(bom, target, result) {
  const out = [], { tls13, tls12, http3 } = result;
  for (const { id, supported } of result.protocols) {
    if (!supported) continue;
    let refs = [], suites = [];
    if (id === 'TLS 1.3') {
      refs = (tls13?.groups ?? []).filter((g) => g.supported).map((g) => bom.keyExchange(g.name, g.kind));
      suites = tls13?.ciphers ?? [];
    } else if (id === tls12?.version) {
      refs = tls12.curves.map((curve) => bom.keyExchange(curve, 'classical'));
      if (tls12.kex_signature) refs.push(bom.signature(tls12.kex_signature, false));
      suites = tls12.ciphers;
    }
    out.push(bom.protocol(target, id, 'tls', id.replace('TLS ', ''), refs, suites.length ? { cipherSuites: suites.map((c) => bom.suite(c, id)) } : {}));
  }
  if (http3?.group) out.push(bom.protocol(target, 'HTTP/3', 'other', '3', [bom.keyExchange(http3.group, http3.kind)]));
  return [...out, ...(result.certificate?.chain ?? []).filter((c) => !c.error).map((c) => bom.certificate(c))];
}

function ssh(bom, target, { protocol_version: version, kex = [], host_keys: hostKeys = [], ciphers = [], macs = [] }) {
  return [bom.protocol(target, `SSH ${version}`, 'ssh', version, [
    ...kex.map((k) => bom.keyExchange(k.name, k.kind, k.weak)),
    ...hostKeys.map((k) => bom.signature(k.name, k.kind === 'pq', k.weak)),
    ...ciphers.map((c) => bom.cipher(c.name, c.key_bits, c.weak)),
    ...macs.map((m) => bom.algorithm('mac', m.name, m.weak ? 0 : null, null, m.weak)),
  ])];
}

function ike(bom, target, info) {
  const chosen = info.negotiated ?? {}, types = {};
  if (chosen.encryption) types.encr = [bom.cipher(chosen.encryption, chosen.encryption_bits || 0)];
  if (info.accepts_3des && chosen.encryption !== '3DES') (types.encr ??= []).push(bom.cipher('3DES', 112, '3DES'));
  if (chosen.prf) types.prf = [bom.algorithm('kdf', chosen.prf)];
  if (chosen.integrity && chosen.integrity !== 'built into AEAD') types.integ = [bom.algorithm('mac', chosen.integrity)];
  const exchanges = [
    ...info.mlkem.filter((m) => m.supported).map((m) => bom.keyExchange(m.name, 'pq')),
    ...info.groups.filter((g) => g.supported).map((g) => bom.keyExchange(g.name, 'classical', g.weak ? 'weak group' : '')),
  ];
  if (exchanges.length) types.ke = exchanges;
  const name = info.ike_version, refs = Object.values(types).flat();
  return [bom.protocol(target, name, 'ike', name.replace('IKEv', ''), refs, refs.length ? { ikev2TransformTypes: types } : {})];
}

/** `report` is what `qguard --json` prints. Targets that could not be scanned are left out. */
export function cbom(report, serial = crypto.randomUUID()) {
  const bom = new Bom(), services = [];
  for (const result of report.results) {
    if (result.status !== 'ok') continue;
    const { target, assessment } = result;
    const refs = result.ssh ? ssh(bom, target, result.ssh) : result.ike ? ike(bom, target, result.ike) : tls(bom, target, result);
    const scheme = target.includes('://') ? '' : result.http ? 'https://' : 'tls://', ref = `service/${target}`;
    services.push({ 'bom-ref': ref, name: target, endpoints: [scheme + target], properties: [
      ['grade', assessment.grade], ['verdict', assessment.verdict], ['key-exchange', assessment.default_group], ['scanned-at', result.scanned_at],
    ].filter(([, value]) => value).map(([key, value]) => ({ name: `qguard:${key}`, value: String(value) })) });
    bom.depends(ref, refs);
  }
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json', bomFormat: 'CycloneDX', specVersion: '1.6',
    serialNumber: `urn:uuid:${serial}`, version: 1,
    metadata: { timestamp: report.generated_at ?? new Date().toISOString(), tools: { components: [{ type: 'application', name: 'qguard', version: report.scanner_version ?? 'unknown' }] } },
    components: [...bom.components.values()], services, dependencies: bom.dependencies,
  };
}
