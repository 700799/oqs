// Unit and loopback integration tests. Run: npm test
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import dgram from 'node:dgram';
import netmod from 'node:net';
import { after, before, describe, it } from 'node:test';
import { promisify } from 'node:util';

import * as node from '../src/net-node.js';
import * as captcha from '../src/captcha.js';
import * as registry from '../src/registry.js';
import * as webapi from '../src/webapi.js';
import * as x509 from '../src/x509.js';
import { Reader, hex } from '../src/bytes.js';
import { assess } from '../src/assess.js';
import { buildClientHello, parseServerHello, newResult, HRR_RANDOM } from '../src/tlsprobe.js';
import * as mlkem from '../src/mlkem.js';
import * as sha3 from '../src/sha3.js';
import { fetchCertificates } from '../src/tls13.js';
import { fromHex } from '../src/bytes.js';
import { denied, fingerprintStack, isPublicAddress, parseTarget, scan, targetKey } from '../src/scan.js';
import { ikeServer, makeCert, sshServer, tlsServer } from './helpers.mjs';

const run = promisify(execFile);
const local = { allowPrivate: true, timeoutMs: 4000 };
const supported = (list) => list.filter((x) => x.supported).map((x) => x.name ?? x.id);

describe('parsing', () => {
  it('parses targets', () => {
    const key = (text) => { const t = parseTarget(text); return targetKey(t.proto, t.host, t.port); };
    assert.deepEqual(parseTarget('https://Example.COM:8443/path?q=1'), { proto: 'tls', host: 'example.com', port: 8443 });
    assert.deepEqual(parseTarget('example.com.'), { proto: 'tls', host: 'example.com', port: 443 });
    assert.deepEqual(parseTarget('ssh://host.example'), { proto: 'ssh', host: 'host.example', port: 22 });
    assert.deepEqual(parseTarget('submission://mx.example'), { proto: 'smtp', host: 'mx.example', port: 587 });
    assert.deepEqual(parseTarget('[2001:db8::1]:8443'), { proto: 'tls', host: '2001:db8::1', port: 8443 });
    assert.equal(parseTarget('bücher.example').host, 'xn--bcher-kva.example');
    assert.equal(key('IKE://vpn.example:500'), 'ike://vpn.example');
    assert.equal(key('smtp://mx.example:587'), 'smtp://mx.example:587');
    assert.equal(key('[2001:db8::1]:8443'), '[2001:db8::1]:8443');
    for (const bad of ['', 'exa mple.com', 'gopher://example.com', 'example.com:99999', '-bad-.com', 'a..b', '[::zz]', 'constructor://x']) {
      assert.throws(() => parseTarget(bad), undefined, bad);
    }
  });

  it('builds a well-formed ClientHello', () => {
    const hello = buildClientHello('example.com', 0x0303, [0x1301, 0x1302], { groups: [0x11ec, 29], tls13: true });
    const r = new Reader(hello);
    assert.equal(r.u8(), 0x16);
    assert.equal(r.u16(), 0x0301);
    assert.equal(r.u16(), hello.length - 5);
    assert.equal(r.u8(), 1);
    assert.equal(r.u24(), hello.length - 9);
    assert.equal(r.u16(), 0x0303);
    r.skip(32);
    assert.equal(r.vec(1).length, 32);
    assert.equal(hex(r.vec(2)), '13011302');
    r.vec(1);
    const exts = new Reader(r.vec(2)), seen = new Map();
    while (exts.left) seen.set(exts.u16(), exts.vec(2));
    assert.equal(hex(seen.get(10)), '000411ec001d');
    assert.equal(hex(seen.get(51)), '0000');              // empty key_share
    assert.equal(hex(seen.get(43)), '020304');
    assert.ok(seen.has(0) && seen.has(13));
    const sslv3 = buildClientHello('example.com', 0x0300, [0x000a], { extensions: false });
    assert.equal(sslv3[2], 0x00);
    assert.ok(buildClientHello('192.0.2.1', 0x0303, [0x1301], { tls13: true }).length < hello.length);   // no SNI for IPs
  });

  it('parses a HelloRetryRequest', () => {
    const body = Buffer.concat([Buffer.from([3, 3]), Buffer.from(HRR_RANDOM), Buffer.from([0]), Buffer.from([0x13, 0x02, 0]),
      Buffer.from('000c002b000203040033000211ec', 'hex')]);
    const res = newResult();
    parseServerHello(new Uint8Array(body), res);
    assert.deepEqual([res.version, res.cipher, res.hrr, res.group], [0x0304, 0x1302, true, 0x11ec]);
  });

  it('knows the registry', () => {
    assert.equal(registry.groupName(0x11ec), 'X25519MLKEM768');
    assert.equal(registry.groupKind(0x11ec), 'pq-hybrid');
    assert.equal(registry.groupKind(29), 'classical');
    assert.equal(registry.groupKind(0x6399), 'pq-draft');
    assert.match(registry.groupName(0xbeef), /unknown/);
    const c = registry.describeCipher(0xc030);
    assert.deepEqual([c.kex, c.forward_secrecy, c.key_bits, c.quantum_bits, c.aead], ['ECDHE', true, 256, 128, true]);
    assert.deepEqual(registry.describeCipher(0x000a).weak, ['DES/3DES']);
    assert.ok(registry.pqOidName('2.16.840.1.101.3.4.3.18'));
    assert.equal(registry.pqOidName('1.2.840.113549.1.1.11'), null);
  });

  it('fingerprints the serving stack', () => {
    assert.deepEqual(fingerprintStack({ server: 'cloudflare', 'cf-ray': 'x' }), ['Cloudflare']);
    assert.deepEqual(fingerprintStack({ server: 'nginx/1.27', via: '1.1 varnish' }), ['nginx', 'Varnish']);
    assert.deepEqual(fingerprintStack({}), []);
  });

  it('describes certificates', async () => {
    const pem = makeCert('localhost');
    const der = new Uint8Array(Buffer.from(pem.cert.replace(/-----[^-]+-----|\s/g, ''), 'base64'));
    const cert = await x509.describe(der);
    assert.deepEqual([cert.subject_cn, cert.self_signed, cert.key_type, cert.key_bits, cert.key_post_quantum, cert.signature_post_quantum],
      ['localhost', true, 'ECDSA secp256r1', 256, false, false]);
    assert.deepEqual(cert.san, ['localhost']);
    assert.match(cert.sha256, /^[0-9a-f]{64}$/);
    assert.ok(x509.nameMatches('localhost', cert) && !x509.nameMatches('other.example', cert));
    assert.ok(x509.nameMatches('a.example.com', { san: ['*.example.com'] }));
    assert.ok(!x509.nameMatches('a.b.example.com', { san: ['*.example.com'] }));
  });
});

describe('ml-kem (FIPS 203)', () => {
  const vectors = JSON.parse(readFileSync(new URL('./vectors/mlkem-acvp.json', import.meta.url), 'utf8'));
  const sha256 = (bytes) => nodeCrypto.createHash('sha256').update(bytes).digest('hex');

  it('computes SHA-3 and SHAKE like the platform does', () => {
    for (const length of [0, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169, 500]) {
      const data = nodeCrypto.randomBytes(length), ref = (name, options) => nodeCrypto.createHash(name, options).update(data).digest('hex');
      assert.equal(hex(sha3.sha3_256(data)), ref('sha3-256'), `sha3-256 of ${length} bytes`);
      assert.equal(hex(sha3.sha3_512(data)), ref('sha3-512'), `sha3-512 of ${length} bytes`);
      assert.equal(hex(sha3.shake256(data, 300)), ref('shake256', { outputLength: 300 }), `shake256 of ${length} bytes`);
      const xof = sha3.shake128(data);                       // squeezed in pieces
      assert.equal(hex(xof.squeeze(3)) + hex(xof.squeeze(400)), ref('shake128', { outputLength: 403 }), `shake128 of ${length} bytes`);
    }
  });

  it('matches the NIST key generation vectors', () => {
    assert.equal(vectors.keygen.length, 9);
    for (const v of vectors.keygen) {
      const pair = mlkem.keygenFromSeed(v.level, fromHex(v.d), fromHex(v.z));
      assert.equal(sha256(pair.publicKey), v.publicKeySha256, `ML-KEM-${v.level} public key`);
      assert.equal(sha256(pair.privateKey), v.privateKeySha256, `ML-KEM-${v.level} private key`);
    }
  });

  it('matches the NIST encapsulation vectors', () => {
    assert.equal(vectors.encapsulate.length, 6);
    for (const v of vectors.encapsulate) {
      const out = mlkem.encapsulateWith(v.level, fromHex(v.publicKey), fromHex(v.m));
      assert.equal(hex(out.sharedSecret), v.sharedSecret.toLowerCase());
      assert.equal(sha256(out.ciphertext), v.ciphertextSha256);
    }
  });

  it('matches the NIST decapsulation vectors, including rejected ciphertexts', () => {
    assert.equal(vectors.decapsulate.filter((v) => v.rejected).length, 6);
    assert.equal(vectors.decapsulate.filter((v) => !v.rejected).length, 6);
    for (const v of vectors.decapsulate) {
      assert.equal(hex(mlkem.decapsulate(v.level, fromHex(v.privateKey), fromHex(v.ciphertext))), v.sharedSecret.toLowerCase(), `ML-KEM-${v.level}`);
    }
  });

  it('round-trips fresh keys and rejects tampering', () => {
    for (const level of [512, 768, 1024]) {
      const pair = mlkem.keygen(level), size = mlkem.sizes(level);
      assert.deepEqual([pair.publicKey.length, pair.privateKey.length], [size.publicKey, size.privateKey]);
      const sent = mlkem.encapsulate(level, pair.publicKey);
      assert.equal(sent.ciphertext.length, size.ciphertext);
      assert.equal(hex(mlkem.decapsulate(level, pair.privateKey, sent.ciphertext)), hex(sent.sharedSecret));
      const tampered = sent.ciphertext.slice();
      tampered[5] ^= 1;
      assert.notEqual(hex(mlkem.decapsulate(level, pair.privateKey, tampered)), hex(sent.sharedSecret));
      assert.throws(() => mlkem.decapsulate(level, pair.privateKey, sent.ciphertext.subarray(1)), /wrong length/);
    }
  });
});

describe('abuse guards', () => {
  it('accepts only public addresses', () => {
    for (const addr of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111', '::ffff:8.8.8.8']) assert.ok(isPublicAddress(addr), addr);
    for (const addr of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0',
      '224.0.0.1', '255.255.255.255', '198.18.0.1', '192.0.2.1', '::1', '::', 'fe80::1', 'fc00::1', 'fd12::1', 'ff02::1', '::ffff:10.0.0.1',
      '::ffff:127.0.0.1', '2001:db8::1', '2002:0a00:0001::1', '64:ff9b::a00:1', 'not-an-address', '']) assert.ok(!isPublicAddress(addr), addr);
  });

  it('refuses private targets', async () => {
    for (const target of ['127.0.0.1', 'localhost', '[::1]', '169.254.169.254', 'ssh://10.0.0.1']) {
      const r = await scan(node, target, { timeoutMs: 1000 });
      assert.equal(r.status, 'error', target);
      assert.equal(r.refused, true, target);
    }
  });

  it('matches the deny list with subdomains', () => {
    assert.ok(denied('example.mil', ['example.mil']) && denied('a.b.example.mil', ['example.mil']));
    assert.ok(!denied('notexample.mil', ['example.mil']) && !denied('example.com', []));
  });

  it('enforces command-line limits', async () => {
    const cli = (...args) => run(process.execPath, ['bin/qguard.mjs', ...args]).then((out) => [0, out.stderr], (err) => [err.code, err.stderr]);
    assert.match((await cli('a.example', 'b.example', 'c.example', '--max-adhoc', '2'))[1], /limit is 2/);
    assert.match((await cli('ssh://a.example', 'ike://b.example'))[1], /not enabled/);
    assert.match((await cli('a.example:8080'))[1], /not a standard tls port/);
    const dir = mkdtempSync(join(tmpdir(), 'qguard-'));
    writeFileSync(join(dir, 'deny.txt'), 'blocked.example  # asked to be excluded\n');
    try {
      assert.deepEqual(await cli('www.blocked.example', '--denylist', join(dir, 'deny.txt')).then(([code, err]) => [code, /on the deny list/.test(err)]), [2, true]);
    } finally { rmSync(dir, { recursive: true }); }
    assert.match((await cli('localhost'))[1], /public address/);
  });
});

describe('ssh', () => {
  const check = async (banner, lists) => {
    const server = await sshServer(banner, lists);
    try { return await scan(node, `ssh://127.0.0.1:${server.port}`, local); } finally { await server.close(); }
  };
  it('grades a modern server', async () => {
    const r = await check('SSH-2.0-OpenSSH_10.0', { kex: ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'curve25519-sha256', 'kex-strict-s-v00@openssh.com'] });
    assert.equal(r.status, 'ok', r.error);
    assert.deepEqual(r.ssh.kex.map((k) => k.kind), ['pq-hybrid', 'pq-hybrid', 'classical']);
    assert.deepEqual([r.ssh.software, r.ssh.strict_kex, r.ssh.modern_client_kex], ['OpenSSH_10.0', true, 'mlkem768x25519-sha256']);
    assert.deepEqual([r.assessment.grade, r.assessment.key_exchange], ['A', 'pq']);
  });
  it('flags classical and weak servers', async () => {
    const r = await check('SSH-2.0-dropbear_2019', { kex: ['diffie-hellman-group14-sha1', 'diffie-hellman-group1-sha1'], hostKeys: ['ssh-rsa', 'ssh-dss'],
      ciphers: ['aes128-cbc', '3des-cbc'], macs: ['hmac-md5'] });
    assert.deepEqual([r.assessment.grade, r.assessment.verdict], ['D', 'Not quantum-safe']);
    assert.deepEqual(r.ssh.ciphers.map((c) => c.weak), ['CBC mode', '3DES']);
  });
  it('handles SSH-1 and non-SSH services', async () => {
    assert.equal((await check('SSH-1.5-old')).assessment.grade, 'F');
    const r = await check('HTTP/1.1 400 Bad Request');
    assert.equal(r.status, 'error');
    assert.match(r.error, /SSH probe failed/);
  });
});

describe('ikev2', () => {
  const check = async (policy, options = {}) => {
    const server = await ikeServer(policy);
    try { return await scan(node, `ike://127.0.0.1:${server.port}`, { ...local, timeoutMs: 1000, ...options }); } finally { await server.close(); }
  };
  it('detects ML-KEM as an additional key exchange', async () => {
    const r = await check({ addke: [36], ppk: true });
    assert.equal(r.status, 'ok', r.error);
    assert.deepEqual(supported(r.ike.groups), ['curve25519', 'modp2048']);
    assert.deepEqual(supported(r.ike.mlkem), ['ml-kem-768']);
    assert.deepEqual([r.ike.negotiated.additional_key_exchange, r.ike.negotiated.encryption], ['ml-kem-768', 'AES-GCM-16-256']);
    assert.ok(r.ike.ppk && r.ike.intermediate && !r.ike.accepts_3des);
    assert.deepEqual(r.ike.vendor_ids, ['strongSwan']);
    assert.deepEqual([r.assessment.grade, r.assessment.key_exchange, r.assessment.default_group], ['A', 'pq', 'curve25519 + ml-kem-768']);
    assert.deepEqual(Object.fromEntries(r.assessment.features.map((f) => [f.id, f.status])),
      { ike_addke: 'yes', ike_intermediate: 'yes', ike_ppk: 'yes', sym256: 'yes' });
  });
  it('grades classical and weak gateways', async () => {
    let r = await check({ groups: [19, 14] });
    assert.deepEqual(supported(r.ike.groups), ['ecp256', 'modp2048']);   // needs the INVALID_KE retry
    assert.equal(r.ike.negotiated.group, 'ecp256');
    assert.deepEqual([r.assessment.grade, r.assessment.verdict], ['C', 'Not quantum-safe']);
    r = await check({ groups: [2], encr: [3, 12] });
    assert.deepEqual(supported(r.ike.groups), ['modp1024']);
    assert.ok(r.ike.accepts_3des);
    assert.equal(r.assessment.grade, 'D');
  });
  it('handles IKEv1, silence and platforms without UDP', async () => {
    const r = await check({ version: 0x10 });
    assert.deepEqual([r.ike.ike_version, r.assessment.grade], ['IKEv1', 'D']);
    const quiet = dgram.createSocket('udp4');
    await new Promise((resolve) => quiet.bind(0, '127.0.0.1', resolve));
    const silent = await scan(node, `ike://127.0.0.1:${quiet.address().port}`, { allowPrivate: true, timeoutMs: 200 });
    quiet.close();
    assert.match(silent.error, /no IKEv2 answer/);
    const noUdp = await scan({ ...node, supportsUdp: false }, 'ike://127.0.0.1', local);
    assert.match(noUdp.error, /needs UDP/);
  });
});

describe('web api', () => {
  const env = { SCAN_SECRET: 'test-secret', SCAN_DIFFICULTY: '8', PUBLIC_PROTOCOLS: 'tls,ssh' };
  const secret = new TextEncoder().encode(env.SCAN_SECRET);
  const headers = { origin: 'https://scan.example', host: 'scan.example' };
  let calls;
  const scanner = async (net, target) => { calls.push(target); return { target, status: 'ok' }; };
  const call = (method, body, extra = {}) => webapi.handle({ method, headers, body: body ? JSON.stringify(body) : '', clientIp: '203.0.113.9',
    env, net: node, denylist: ['example.mil'], scanner, ...extra });
  async function solve(challenge, bits) {
    for (let nonce = 0; ; nonce++) {
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${challenge}:${nonce}`)));
      if (webapi.leadingZeroBits(digest) >= bits) return String(nonce);
    }
  }
  /** A request body that passes every check, with a CAPTCHA whose answer we chose. */
  async function ticket(target, answer = 'ACDEH') {
    const info = (await call('GET')).body;
    return { target, challenge: info.challenge, nonce: await solve(info.challenge, info.difficulty), captcha_id: await captcha.sign(secret, 'ACDEH'), captcha: answer };
  }
  before(() => { webapi.reset(); calls = []; });

  it('describes itself', async () => {
    const { status, body } = await call('GET');
    assert.equal(status, 200);
    assert.ok(body.instant && body.captcha_id && body.difficulty === 8);
    assert.deepEqual(body.protocols, ['tls', 'ssh']);
    const png = Buffer.from(body.captcha_image.split(',')[1], 'base64');
    assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
    assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [captcha.WIDTH, captcha.HEIGHT]);
    assert.ok(png.length > 1000);
  });

  it('scans, then serves from cache', async () => {
    const first = await call('POST', await ticket('https://Example.com/'));
    assert.deepEqual([first.status, first.body.cached, first.body.result.target], [200, false, 'example.com']);
    const again = await call('POST', { target: 'example.com' });      // cached results need no puzzle
    assert.deepEqual([again.status, again.body.cached], [200, true]);
    assert.deepEqual(calls, ['example.com']);
  });

  it('refuses bots', async () => {
    const good = await ticket('a.example');
    assert.equal((await call('POST', good, { headers: { host: 'scan.example' } })).status, 403);                 // no Origin
    assert.equal((await call('POST', good, { headers: { origin: 'https://evil.example', host: 'scan.example' } })).status, 403);
    assert.match((await call('POST', { target: 'a.example' })).body.error, /Missing verification/);
    assert.match((await call('POST', { ...good, nonce: 'x' })).body.error, /Verification failed/);
    assert.match((await call('POST', { ...good, challenge: good.challenge.replace(/.$/, (c) => (c === '0' ? '1' : '0')) })).body.error, /Invalid/);
    assert.equal((await call('POST', good)).status, 200);
    webapi.reset();
    calls = [];
    const used = await ticket('b.example');
    assert.equal((await call('POST', used)).status, 200);
    assert.match((await call('POST', { ...used, target: 'c.example' })).body.error, /already used/);              // replay
  });

  it('checks the CAPTCHA', async () => {
    const wrong = await call('POST', await ticket('d.example', 'WRONG'));
    assert.deepEqual([wrong.status, wrong.body.captcha_failed], [403, true]);
    assert.equal((await call('POST', await ticket('d.example', ' acd eh '))).status, 200);                          // case and spaces ignored
    const old = await captcha.sign(secret, 'ACDEH', Date.now() / 1000 - 3600);
    assert.match(await captcha.verify(secret, old, 'ACDEH', 600), /expired/);
    assert.equal(await captcha.verify(secret, await captcha.sign(secret, 'ACDEH'), 'ACDEH', 600), null);
    assert.match(await captcha.verify(new TextEncoder().encode('other'), await captcha.sign(secret, 'ACDEH'), 'ACDEH', 600), /did not match/);
    assert.match(captcha.randomText(), new RegExp(`^[${captcha.ALPHABET}]{${captcha.LENGTH}}$`));
  });

  it('applies the target policy', async () => {
    assert.match((await call('POST', { target: 'smtp://mx.example' })).body.error, /STARTTLS scanning is not enabled/);
    assert.match((await call('POST', { target: 'a.example:8080' })).body.error, /not a standard port/);
    assert.equal((await call('POST', { target: 'www.example.mil' })).status, 403);
    assert.equal((await call('POST', { target: 'not a host' })).status, 400);
    assert.equal((await call('POST', { target: 'x'.repeat(9000) })).status, 400);
    assert.equal((await call('PUT')).status, 405);
    const refused = await call('POST', await ticket('e.example'), { scanner: async (net, target) => ({ target, refused: true }) });
    assert.match(refused.body.error, /public address/);
    const ike = await webapi.handle({ method: 'POST', headers, body: JSON.stringify({ target: 'ike://vpn.example' }),
      env: { ...env, PUBLIC_PROTOCOLS: 'ike' }, net: { ...node, supportsUdp: false } });
    assert.match(ike.body.error, /not available on this hosting platform/);
  });

  it('rate limits each visitor', async () => {
    webapi.reset();
    const statuses = [];
    for (let i = 0; i < 7; i++) statuses.push((await call('POST', { target: `h${i}.example` })).status);
    assert.deepEqual(statuses, [403, 403, 403, 403, 403, 429, 429]);
  });
});

describe('grading', () => {
  const GROUPS = { X25519MLKEM768: 'pq-hybrid', SecP384r1MLKEM1024: 'pq-hybrid', MLKEM512: 'pq', MLKEM1024: 'pq', x25519: 'classical' };
  function fake({ groups = [], chosen = null, protocols = ['TLS 1.2', 'TLS 1.3'], suites12 = [0xc030], pqCert = false, trusted = true, handshake = null } = {}) {
    const has13 = protocols.includes('TLS 1.3');
    return {
      protocols: ['SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3'].map((id) => ({ id, supported: protocols.includes(id), detail: '' })),
      tls13: has13 ? { groups: groups.map((name) => ({ id: '0x0000', name, kind: GROUPS[name], note: '', supported: true })),
        selected_pq_first: chosen, selected_pq_first_kind: chosen ? GROUPS[chosen] : null, selected_classical_first: chosen,
        pq_enforced: chosen ? GROUPS[chosen] !== 'classical' : false, ciphers: [registry.describeCipher(0x1302)], pq_handshake: handshake } : null,
      tls12: suites12.length ? { version: 'TLS 1.2', ciphers: suites12.map(registry.describeCipher), curves: ['x25519'], default_curve: 'x25519', dh_bits: null, kex_signature: null } : null,
      certificate: { trusted, trust_error: trusted === false ? 'self-signed certificate' : null, chain: [{ subject_cn: 'x', key_type: pqCert ? 'ML-DSA-65' : 'RSA', key_bits: 2048,
        key_post_quantum: pqCert, signature_algorithm: pqCert ? 'ML-DSA-65' : 'sha256WithRSAEncryption', signature_post_quantum: pqCert,
        not_after: new Date(Date.now() + 90 * 86400e3).toISOString(), self_signed: false, is_ca: false }] },
      http: null, connection: {},
    };
  }
  const pq = { groups: ['X25519MLKEM768', 'x25519'], chosen: 'X25519MLKEM768' };

  it('assigns grades', () => {
    const grade = (options) => assess(fake(options)).grade;
    assert.equal(grade({ ...pq, pqCert: true }), 'A+');
    assert.equal(grade(pq), 'A');
    assert.equal(grade({ ...pq, trusted: null }), 'A');            // chain not verified on this platform: no penalty
    assert.equal(grade({ ...pq, trusted: false }), 'B');
    assert.equal(grade({ ...pq, handshake: { group: 'X25519MLKEM768', verified: false, error: 'alert: handshake_failure' } }), 'B');
    assert.equal(grade({ ...pq, handshake: { group: 'X25519MLKEM768', verified: null, error: 'timeout' } }), 'A');   // could not be tested
    assert.equal(grade({ ...pq, protocols: ['TLS 1.0', 'TLS 1.2', 'TLS 1.3'] }), 'B');
    assert.equal(grade({ groups: ['X25519MLKEM768', 'x25519'], chosen: 'x25519' }), 'B');
    assert.equal(grade({ groups: ['x25519'], chosen: 'x25519' }), 'C');
    assert.equal(grade({ protocols: ['TLS 1.2'] }), 'D');
    assert.equal(grade({ ...pq, suites12: [0xc030, 0x0002] }), 'F');   // NULL cipher
    assert.equal(grade({ protocols: ['SSL 3.0', 'TLS 1.2'] }), 'F');
  });

  it('weighs the ML-KEM parameter set', () => {
    const check = (options) => { const a = assess(fake(options)); return { a, f: Object.fromEntries(a.features.map((x) => [x.id, x])) }; };
    let { a, f } = check({ groups: ['MLKEM512', 'x25519'], chosen: 'MLKEM512' });
    assert.equal(a.grade, 'B');
    assert.ok(a.findings.some((x) => x.severity === 'warn' && x.title === 'Only ML-KEM-512 is offered'));
    assert.deepEqual([f.mlkem_level.status, f.cnsa2.status], ['partial', 'no']);
    ({ a, f } = check({ groups: ['MLKEM512', 'X25519MLKEM768', 'x25519'], chosen: 'MLKEM512' }));
    assert.equal(a.grade, 'B');
    assert.ok(a.findings.some((x) => x.title === 'Server prefers ML-KEM-512' && /X25519MLKEM768/.test(x.detail)));
    ({ a, f } = check(pq));
    assert.equal(a.grade, 'A');
    assert.ok(a.findings.some((x) => x.severity === 'info' && x.title === 'Key exchange strength: ML-KEM-768 (NIST category 3)'));
    assert.deepEqual([f.mlkem_level.status, f.cnsa2.status], ['yes', 'no']);
    assert.match(f.mlkem_level.detail, /Strongest offered: ML-KEM-768 \(NIST category 3\)\. Modern clients get X25519MLKEM768 \(category 3\)\./);
    ({ a, f } = check({ groups: ['SecP384r1MLKEM1024', 'X25519MLKEM768', 'x25519'], chosen: 'X25519MLKEM768' }));
    assert.deepEqual([a.grade, f.mlkem_level.status, f.cnsa2.status], ['A', 'yes', 'partial']);
    ({ a, f } = check({ groups: ['SecP384r1MLKEM1024', 'x25519'], chosen: 'SecP384r1MLKEM1024' }));
    assert.deepEqual([a.grade, f.cnsa2.status], ['A', 'yes']);
    ({ a, f } = check({ groups: ['MLKEM1024'], chosen: 'MLKEM1024' }));          // pure ML-KEM is noted, not penalised
    assert.deepEqual([a.grade, f.cnsa2.status, f.hybrid.status], ['A', 'yes', 'no']);
    assert.ok(a.findings.some((x) => x.severity === 'info' && x.title === 'Pure ML-KEM only, no hybrid'));
    ({ f } = check({ groups: ['x25519'], chosen: 'x25519' }));
    assert.deepEqual([f.mlkem_level.status, f.cnsa2.status], ['no', 'no']);
  });

  it('builds the feature checklist and verdicts', () => {
    const a = assess(fake(pq));
    const status = Object.fromEntries(a.features.map((f) => [f.id, f.status]));
    assert.deepEqual([status.pq_kex, status.hybrid, status.pq_default, status.tls13, status.pq_auth], ['yes', 'yes', 'yes', 'yes', 'no']);
    assert.ok(a.features.every((f) => f.name && f.what && f.detail && ['yes', 'partial', 'no', 'unknown'].includes(f.status)));
    assert.deepEqual([a.verdict, a.key_exchange, a.default_group], ['Quantum-safe key exchange', 'pq', 'X25519MLKEM768']);
    const verified = assess(fake({ ...pq, handshake: { group: 'X25519MLKEM768', verified: true, error: null } }));
    assert.ok(verified.findings.some((f) => f.severity === 'good' && f.title === 'Post-quantum handshake verified with X25519MLKEM768'));
    assert.match(verified.features[0].detail, /Verified by a completed handshake with X25519MLKEM768/);
    const failed = assess(fake({ ...pq, handshake: { group: 'X25519MLKEM768', verified: false, error: 'alert: handshake_failure' } }));
    assert.ok(failed.findings.some((f) => f.severity === 'warn' && /handshake with X25519MLKEM768 failed/.test(f.title)));
    assert.equal(failed.features[0].status, 'partial');
    assert.equal(assess(fake({ ...pq, pqCert: true })).verdict, 'Quantum-safe');
    // A post-quantum leaf under a classical intermediate is only partly safe, and the report says which link is not.
    const mixed = fake({ ...pq, pqCert: true });
    mixed.certificate.chain.push({ subject_cn: 'Old CA', key_type: 'RSA', key_bits: 4096, key_post_quantum: false,
      signature_algorithm: 'sha384WithRSAEncryption', signature_post_quantum: false, self_signed: false, is_ca: true });
    const partly = assess(mixed);
    assert.deepEqual([partly.authentication, partly.grade], ['partial', 'A']);
    assert.match(partly.findings.find((f) => /Partially post-quantum/.test(f.title)).detail,
      /Still classical: intermediate Old CA \(RSA key, signed with sha384WithRSAEncryption\)\.$/);
    const auth = partly.features.find((f) => f.id === 'pq_auth');
    assert.equal(auth.status, 'partial');
    assert.match(auth.detail, /^1 of 2 certificate\(s\) sent are post-quantum: leaf x \(ML-DSA-65 key, signed with ML-DSA-65\); intermediate Old CA/);
    assert.match(a.features.find((f) => f.id === 'pq_auth').detail, /^0 of 1 certificate/);
    assert.equal(assess(fake({ groups: ['x25519'], chosen: 'x25519' })).verdict, 'Not quantum-safe');
    assert.equal(assess(fake({ protocols: ['SSL 3.0'] , suites12: [] })).verdict, 'Insecure today');
  });
});

describe('loopback tls', () => {
  let pem;
  const open = [];
  before(() => { pem = makeCert('localhost'); });
  after(() => Promise.all(open.map((s) => s.close())));
  const check = async (options, smtp = false, net = node) => {
    const server = await tlsServer(pem, options, smtp);
    open.push(server);
    return scan(net, `${smtp ? 'smtp://' : ''}localhost:${server.port}`, local);
  };
  const versions = (r) => r.protocols.filter((p) => p.supported).map((p) => p.id);

  it('scans a default server', async () => {
    const r = await check();
    assert.equal(r.status, 'ok', r.error);
    assert.deepEqual(versions(r), ['TLS 1.2', 'TLS 1.3']);
    const groups = supported(r.tls13.groups);
    assert.ok(groups.includes('x25519'));
    assert.deepEqual(r.tls13.ciphers.map((c) => c.name).sort(), ['TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256']);
    assert.ok(r.tls12.ciphers.length && r.tls12.ciphers.every((c) => c.kex === 'ECDHE') && r.tls12.ciphers_complete);
    assert.ok(r.tls12.curves.includes('secp256r1'));
    const leaf = r.certificate.chain[0];
    assert.deepEqual([leaf.subject_cn, leaf.key_type, leaf.key_post_quantum], ['localhost', 'ECDSA secp256r1', false]);
    assert.deepEqual([r.certificate.source, r.certificate.trusted, r.certificate.trust_error], ['handshake', false, 'self-signed certificate']);
    assert.equal(r.connection.version, 'TLSv1.3');
    assert.deepEqual(r.http.stack, ['nginx']);
    assert.ok(r.http.http3 && r.http.status === 200);
    if (groups.includes('X25519MLKEM768')) {                 // OpenSSL 3.5+
      assert.deepEqual(r.tls13.pq_handshake, { group: 'X25519MLKEM768', verified: true, error: null });
      assert.equal(r.connection.group, 'X25519MLKEM768');
      assert.ok(r.assessment.findings.some((f) => f.title === 'Post-quantum handshake verified with X25519MLKEM768'));
      assert.equal(r.tls13.selected_pq_first, 'X25519MLKEM768');
      assert.deepEqual([r.assessment.key_exchange, r.assessment.grade], ['pq', 'B']);   // untrusted certificate caps it
    } else assert.equal(r.assessment.key_exchange, 'classical');
  });

  it('completes a real key exchange with every post-quantum group', async (t) => {
    const GROUPS = { X25519MLKEM768: 0x11ec, SecP256r1MLKEM768: 0x11eb, SecP384r1MLKEM1024: 0x11ed, MLKEM512: 0x0200, MLKEM768: 0x0201, MLKEM1024: 0x0202 };
    let done = 0;
    for (const [name, code] of Object.entries(GROUPS)) {
      let server;
      try { server = await tlsServer(pem, { ecdhCurve: name, minVersion: 'TLSv1.3' }); } catch { continue; }   // TLS library without ML-KEM
      open.push(server);
      const got = await fetchCertificates(node, '127.0.0.1', server.port, 'localhost', { groups: [code], timeoutMs: 4000 });
      assert.equal(got.group, name);
      assert.equal(got.certs.length, 1);                      // decrypted, so both sides derived the same secret
      done++;
    }
    if (!done) t.skip('this Node build has no ML-KEM TLS groups to test against');
    // A server without the group refuses instead of completing.
    const classical = await tlsServer(pem, { ecdhCurve: 'prime256v1' });
    open.push(classical);
    await assert.rejects(fetchCertificates(node, '127.0.0.1', classical.port, 'localhost', { groups: [0x11ec], timeoutMs: 4000 }), /alert|closed/);
    const r = await scan(node, `localhost:${classical.port}`, local);
    assert.equal(r.tls13.pq_handshake, null);
  });

  it('scans a classical-only server', async () => {
    const r = await check({ ecdhCurve: 'prime256v1' });
    assert.deepEqual(supported(r.tls13.groups), ['secp256r1']);
    assert.deepEqual(r.tls12.curves, ['secp256r1']);
    assert.deepEqual([r.assessment.key_exchange, r.assessment.verdict], ['classical', 'Not quantum-safe']);
    assert.equal(r.certificate.chain[0].subject_cn, 'localhost');   // handshake over P-256
  });

  it('scans TLS 1.2-only and TLS 1.3-only servers', async () => {
    let r = await check({ maxVersion: 'TLSv1.2' });
    assert.deepEqual(versions(r), ['TLS 1.2']);
    assert.equal(r.tls13, null);
    assert.equal(r.assessment.grade, 'D');
    assert.deepEqual([r.certificate.chain[0].subject_cn, r.certificate.source], ['localhost', 'TLS 1.2 flight']);
    r = await check({ minVersion: 'TLSv1.3' });
    assert.deepEqual(versions(r), ['TLS 1.3']);
    assert.equal(r.tls12, null);
    assert.equal(r.certificate.chain[0].subject_cn, 'localhost');
  });

  it('finds broken ciphers on a legacy server, also under a connection cap', async () => {
    const legacy = { ciphers: 'ALL:@SECLEVEL=0', minVersion: 'TLSv1', maxVersion: 'TLSv1.2' };
    let r = await check(legacy);
    assert.deepEqual(versions(r), ['TLS 1.0', 'TLS 1.1', 'TLS 1.2']);
    assert.ok(r.assessment.findings.some((f) => f.title.includes('Deprecated protocols')));
    assert.equal(r.assessment.grade, 'F');
    let connections = 0;
    const capped = { ...node, maxConnections: 40, connect: (...args) => { connections++; return node.connect(...args); } };
    r = await check(legacy, false, capped);
    assert.equal(r.assessment.grade, 'F');
    assert.equal(r.tls12.ciphers_complete, false);
    assert.ok(connections <= 40, `${connections} connections`);
    connections = 0;
    r = await check({}, false, capped);
    assert.equal(r.status, 'ok');
    assert.ok(connections <= 40, `${connections} connections`);
  });

  it('scans SMTP with STARTTLS', async () => {
    const r = await check({}, true);
    assert.equal(r.status, 'ok', r.error);
    assert.deepEqual([r.protocol, r.service], ['starttls', 'SMTP STARTTLS']);
    assert.match(r.target, /^smtp:\/\/localhost:\d+$/);
    assert.deepEqual(versions(r), ['TLS 1.2', 'TLS 1.3']);
    assert.ok(supported(r.tls13.groups).includes('x25519'));
    assert.equal(r.certificate.chain[0].subject_cn, 'localhost');
    assert.match(r.banner, /Postfix/);
    assert.equal(r.http, null);
    const plain = await check({}, 'plain');
    assert.equal(plain.status, 'error');
    assert.match(plain.error, /does not offer STARTTLS/);
  });

  it('reports non-TLS services and closed ports', async () => {
    const plain = netmod.createServer((socket) => { socket.on('error', () => {}); socket.on('data', () => socket.end('hello\r\n')); });
    await new Promise((resolve) => plain.listen(0, '127.0.0.1', resolve));
    const { port } = plain.address();
    let r = await scan(node, `127.0.0.1:${port}`, { allowPrivate: true, timeoutMs: 1000 });
    assert.equal(r.status, 'error');
    assert.match(r.error, /No TLS handshake succeeded/);
    await new Promise((resolve) => plain.close(resolve));
    r = await scan(node, `127.0.0.1:${port}`, { allowPrivate: true, timeoutMs: 1000 });
    assert.match(r.error, /TCP connection/);
  });
});
