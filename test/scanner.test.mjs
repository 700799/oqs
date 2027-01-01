// Unit and loopback integration tests. Run: npm test
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import dgram from 'node:dgram';
import netmod from 'node:net';
import tls from 'node:tls';
import { after, before, describe, it } from 'node:test';
import { promisify } from 'node:util';

import { cbom } from '../public/cbom.js';
import * as node from '../src/net-node.js';
import * as captcha from '../src/captcha.js';
import * as registry from '../src/registry.js';
import * as webapi from '../src/webapi.js';
import * as x509 from '../src/x509.js';
import { Reader, hex } from '../src/bytes.js';
import { assess, assessIke, assessSsh } from '../src/assess.js';
import { buildClientHello, parseServerHello, newResult, HRR_RANDOM } from '../src/tlsprobe.js';
import * as mlkem from '../src/mlkem.js';
import * as sha3 from '../src/sha3.js';
import { fetchCertificates } from '../src/tls13.js';
import { fromHex } from '../src/bytes.js';
import { Scanner, denied, fingerprintStack, isPublicAddress, parseTarget, scan, targetKey } from '../src/scan.js';
import * as chacha from '../src/chacha.js';
import * as quicprobe from '../src/quicprobe.js';
import { faultyProxy, ikeServer, makeCert, quicServer, sshServer, tlsServer } from './helpers.mjs';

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
    assert.equal(registry.groupKind(0x11ee), 'pq-hybrid');                             // curveSM2MLKEM768
    assert.equal(registry.pqOidName('2.16.840.1.101.3.4.3.46'), 'HashSLH-DSA-SHAKE-256f');
    // A server with only an SLH-DSA certificate can answer us, but one with a second certificate shows that instead.
    assert.equal([...registry.SIG_SCHEMES.values()].at(-1), 'slhdsa_shake_256f');
    const ecdh = registry.describeCipher(0xc031);
    assert.deepEqual([ecdh.kex, ecdh.forward_secrecy], ['static ECDH', false]);
    assert.deepEqual(registry.describeCipher(0xc010).weak, ['no encryption']);
    assert.deepEqual(registry.describeCipher(0x00a7).weak, ['unauthenticated']);
    assert.equal(registry.describeCipher(0x0006).encryption, 'export-grade');
    assert.deepEqual([0xc09c, 0x1304, 0xc02f].map((code) => registry.describeCipher(code).encryption), ['AES_128_CCM', 'AES_128_CCM', 'AES_128_GCM']);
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

  it('refuses keys that FIPS 203 calls invalid', () => {
    // Every coefficient must be below q = 3329. tools/wycheproof.mjs runs Google's full set of such keys.
    for (const level of [512, 768, 1024]) {
      const pair = mlkem.keygen(level), last = mlkem.sizes(level).publicKey - 32 - 3;
      for (const at of [0, 3, 384, last]) {
        for (const [low, high, valid] of [[3328, 3328, true], [3329, 0, false], [0, 3329, false], [4095, 4095, false]]) {
          const key = pair.publicKey.slice();
          key.set([low & 255, low >> 8 | (high & 15) << 4, high >> 4], at);
          if (valid) mlkem.encapsulate(level, key);
          else assert.throws(() => mlkem.encapsulate(level, key), /public key is not valid/, `ML-KEM-${level} byte ${at}: ${low}, ${high}`);
        }
      }
      const broken = pair.privateKey.slice();
      broken[broken.length - 40] ^= 1;                       // the stored hash of the public key
      assert.throws(() => mlkem.decapsulate(level, broken, new Uint8Array(mlkem.sizes(level).ciphertext)), /private key is not valid/);
    }
  });
});

describe('chacha20-poly1305 and quic packets', () => {
  it('decrypts what the platform encrypts, and nothing else', () => {
    for (const length of [0, 1, 16, 63, 64, 65, 1000]) {
      const [key, nonce, aad, text] = [32, 12, length % 21, length].map((n) => new Uint8Array(nodeCrypto.randomBytes(n)));
      const c = nodeCrypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
      c.setAAD(aad, { plaintextLength: length });
      const sealed = new Uint8Array(Buffer.concat([c.update(text), c.final(), c.getAuthTag()]));
      assert.equal(hex(chacha.open(key, nonce, sealed, aad)), hex(text), `${length} bytes`);
      sealed[sealed.length - 1] ^= 1;
      assert.throws(() => chacha.open(key, nonce, sealed, aad), /authentication failed/);
    }
  });

  it("decodes the server packet of RFC 9001 appendix A.3", async () => {
    const packet = fromHex('cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee');
    const chunks = [];
    await quicprobe.readDatagram(packet, fromHex('8394c8f03e515708'), chunks);
    const res = newResult();
    parseServerHello(chunks[0][1].subarray(4), res);
    assert.deepEqual([chunks[0][0], res.version, res.cipher, res.group], [0, 0x0304, 0x1301, 0x001d]);
  });

  it('asks a QUIC server for its group', async () => {
    const ask = async (group, mode) => {
      const server = await quicServer(0, group, mode);
      try { return await quicprobe.probe(node, '127.0.0.1', server.port, 'localhost', [0x11ec, 0x1d], 300); } finally { await server.close(); }
    };
    assert.deepEqual(await ask(0x11ec), { group: 0x11ec, error: null });
    assert.deepEqual(await ask(0x1d, 'retry'), { group: 0x1d, error: null });          // address validation first
    assert.deepEqual(await ask(0x1d, 'refuse'), { group: null, error: 'alert: handshake_failure' });
    assert.deepEqual(await ask(0x1d, 'silent'), { group: null, error: 'no answer' });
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
    const [code, text] = await cli('localhost');
    assert.deepEqual([code, /public address/.test(text)], [1, true]);
    assert.equal((await cli('localhost', '--ignore-errors'))[0], 0);
    assert.deepEqual(await cli(), [2, 'no targets to scan; try: qguard example.com\n']);
  });

  it('explains results on the command line', async () => {
    const [old, good] = await Promise.all([sshServer('SSH-2.0-OpenSSH_8.9p1', { kex: ['curve25519-sha256'] }), sshServer('SSH-2.0-OpenSSH_10.0', { kex: ['mlkem768x25519-sha256'] })]);
    const options = ['--protocols', 'ssh', '--any-port', '--allow-private'];
    const cli = (...args) => run(process.execPath, ['bin/qguard.mjs', ...args, ...options]).then((out) => [0, out.stdout], (err) => [err.code, err.stdout]);
    try {
      const target = `ssh://127.0.0.1:${old.port}`, [code, text] = await cli(target);
      assert.equal(code, 0);                                    // a bad grade is a result, not a failure
      assert.match(text, /C   No  .*\n    Why: Every session.*\n    - No post-quantum key exchange\n    Fix: .*\n      OpenSSH, sshd_config .*:\n        KexAlgorithms \^mlkem768x25519-sha256\n$/);
      assert.match((await cli(target, '--brief'))[1], /^ssh:[^\n]*\n$/);
      assert.match((await cli(`ssh://127.0.0.1:${good.port}`))[1], /^ssh:\S+ +A   Yes, for current SSH clients +kex=mlkem768x25519-sha256 *\n$/);
      assert.deepEqual((await cli(target, 'not_a_host!', '--brief'))[0], 1);        // one of the two was never scanned
    } finally { await Promise.all([old.close(), good.close()]); }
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
  it('recognises weak methods under their Kerberos, numeric and vendor names', async () => {
    const hash = 'toWM5Slw5Ew8Mqkay+al2g==';
    for (const [name, weak] of [[`gss-group1-sha1-${hash}`, 'SHA-1 and 1024-bit DH'], [`gss-gex-sha1-${hash}`, 'SHA-1'], ['diffie-hellman-group1-sha256', '1024-bit DH'],
      ['ecdh-sha2-1.2.840.10045.3.1.1', 'small curve'], ['ecdh-sha2-nistp192', 'small curve'], ['Diffie-Hellman-Group14-SHA1', 'SHA-1'],
      [`gss-group14-sha256-${hash}`, ''], [`gss-curve25519-sha256-${hash}`, ''], ['ecdh-sha2-nistp256', ''], ['curve25519-sha256', ''], ['constructor', '']]) {
      const r = await check('SSH-2.0-OpenSSH_8.7', { kex: ['curve25519-sha256', name] });
      assert.deepEqual([r.ssh.kex.at(-1).weak, r.assessment.grade], [weak, weak ? 'D' : 'C'], name);
    }
    const r = await check('SSH-2.0-x', { kex: ['curve25519-sha256'], hostKeys: ['ssh-ed25519', 'ssh-rsa-cert-v01@openssh.com', 'null'],
      ciphers: ['aes256-ctr', 'idea-cbc', 'des-cbc@ssh.com', 'seed-cbc@ssh.com', 'serpent256-ctr'], macs: ['hmac-sha1', 'hmac-ripemd160', 'md5'] });
    assert.deepEqual(r.ssh.host_keys.map((k) => k.weak), ['', 'RSA with SHA-1', '']);
    assert.deepEqual(r.ssh.ciphers.map((c) => [c.weak, c.key_bits]), [['', 256], ['IDEA', 128], ['DES', 56], ['CBC mode', 0], ['', 256]]);
    assert.deepEqual(r.ssh.macs.map((m) => m.weak), ['', '', 'no integrity']);        // HMAC survives collisions; a bare hash is no MAC
  });
  it('does not list extension signals as key exchange methods', async () => {
    const r = await check('SSH-2.0-dropbear_2025.88', { kex: ['curve25519-sha256', 'kexguess2@matt.ucc.asn.au', 'ext-info-s', 'kex-strict-s'] });
    assert.deepEqual([r.ssh.kex.map((k) => k.name), r.ssh.strict_kex], [['curve25519-sha256'], true]);
  });
  it('completes a real ML-KEM key exchange and checks the signature', async () => {
    const kex = ['mlkem768x25519-sha256', 'curve25519-sha256'];
    for (const [algorithm, type, bits] of [['ssh-ed25519', 'ssh-ed25519', 256], ['ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp256', 256], ['rsa-sha2-512', 'ssh-rsa', 2048]]) {
      const r = await check('SSH-2.0-OpenSSH_10.0', { kex, hostKeys: [algorithm] });
      assert.deepEqual(r.ssh.pq_handshake, { method: kex[0], verified: true, host_key: type, host_key_bits: bits, error: null });
      assert.equal(r.assessment.grade, 'A');
      assert.match(r.assessment.features[0].detail, /Verified by a completed handshake with mlkem768x25519-sha256\.$/);
    }
    let r = await check('SSH-2.0-odd  ', { kex, fault: 'secret' });                    // trailing blanks are part of the signed banner
    assert.deepEqual([r.ssh.pq_handshake.verified, r.assessment.grade, r.assessment.features[0].status], [false, 'B', 'partial']);
    assert.equal(r.assessment.verdict, 'Partly quantum-safe');
    assert.match(r.ssh.pq_handshake.error, /shared secrets differ/);
    assert.equal((await check('SSH-2.0-odd  ', { kex })).ssh.pq_handshake.verified, true);
    r = await check('SSH-2.0-x', { kex, fault: 'close' });
    assert.deepEqual([r.ssh.pq_handshake.verified, r.assessment.grade], [false, 'B']);
    r = await check('SSH-2.0-x', { kex, hostKeys: ['ssh-mldsa44-ed25519'] });          // cannot be checked: no penalty
    assert.deepEqual([r.ssh.pq_handshake.verified, r.assessment.grade], [null, 'A+']);
    r = await check('SSH-2.0-x', { kex, hostKeys: ['rsa-sha2-512'], rsaBits: 1024 });
    assert.equal(r.assessment.grade, 'B');
    assert.ok(r.assessment.findings.some((f) => f.severity === 'bad' && f.title === 'RSA host key below 2048 bits (1024)'));
  });

  it('puts a broken cipher above a post-quantum key exchange', async () => {
    const r = await check('SSH-2.0-x', { kex: ['sntrup761x25519-sha512'], ciphers: ['arcfour', 'aes256-ctr'] });
    assert.deepEqual([r.assessment.grade, r.assessment.verdict], ['F', 'Insecure today']);
  });

  it('looks at both directions', async () => {
    const r = await check('SSH-2.0-x', { kex: ['curve25519-sha256'], clientCiphers: ['aes256-gcm@openssh.com', 'arcfour'], clientMacs: ['hmac-md5'] });
    assert.deepEqual(r.ssh.ciphers.map((c) => c.name), ['aes256-gcm@openssh.com', 'arcfour']);
    assert.deepEqual(r.ssh.macs.map((m) => m.weak), ['', 'MD5']);
    assert.equal(r.assessment.grade, 'F');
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
  it('gives a busy gateway its cookie back and leaves few connections half-open', async () => {
    const server = await ikeServer({ groups: [31, 14], addke: [35, 36, 37], encr: [20, 3], guarded: true });
    try {
      const { ike } = await scan(node, `ike://127.0.0.1:${server.port}`, { ...local, timeoutMs: 1000 });
      assert.deepEqual([supported(ike.groups), supported(ike.mlkem), ike.accepts_3des], [['curve25519', 'modp2048'], ['ml-kem-768', 'ml-kem-1024', 'ml-kem-512'], true]);
      assert.deepEqual(server.count, { halfOpen: 4, cookies: 1 });
    } finally { await server.close(); }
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
    for (const [group, name] of [[1, 'modp768'], [22, 'modp1024s160']]) {
      r = await check({ groups: [31, group] });
      assert.deepEqual(supported(r.ike.groups), ['curve25519', name]);
      assert.equal(r.assessment.grade, 'D');
    }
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
    return { target, challenge: info.challenge, nonce: await solve(info.challenge, info.difficulty), captcha_id: await captcha.sign(secret, 'ACDEH', info.challenge), captcha: answer };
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
    const old = await captcha.sign(secret, 'ACDEH', 'p', Date.now() / 1000 - 3600);
    assert.match(await captcha.verify(secret, old, 'ACDEH', 'p', 600), /expired/);
    assert.equal(await captcha.verify(secret, await captcha.sign(secret, 'ACDEH', 'p'), 'ACDEH', 'p', 600), null);
    assert.match(await captcha.verify(new TextEncoder().encode('other'), await captcha.sign(secret, 'ACDEH', 'p'), 'ACDEH', 'p', 600), /did not match/);
    assert.match(captcha.randomText(), new RegExp(`^[${captcha.ALPHABET}]{${captcha.LENGTH}}$`));
  });

  it('accepts each CAPTCHA image once, for one guess', async () => {
    webapi.reset();
    const first = await ticket('once.example'), second = await ticket('twice.example');
    assert.equal((await call('POST', first)).status, 200);
    assert.equal((await call('POST', { ...second, captcha_id: first.captcha_id })).body.captcha_failed, true);     // a solved image with a new puzzle
    assert.match((await call('POST', second)).body.error, /already used/);
    const wrong = await ticket('guess.example', 'AAAAA'), fresh = await ticket('guess.example');
    assert.equal((await call('POST', wrong)).body.captcha_failed, true);
    assert.equal((await call('POST', { ...fresh, captcha_id: wrong.captcha_id })).body.captcha_failed, true);     // a second guess
  });

  it('counts a whole IPv6 network as one visitor', async () => {
    webapi.reset();
    assert.deepEqual(['203.0.113.9', '::ffff:203.0.113.9', '2001:DB8:1:2::9', '2001:db8:1:2:aa:bb:cc:dd', '2001:db8::1', '::1', 'unknown'].map(webapi.visitor),
      ['203.0.113.9', '203.0.113.9', '2001:db8:1:2', '2001:db8:1:2', '2001:db8:0:0', '0:0:0:0', 'unknown']);
    const statuses = [];
    for (let i = 1; i <= 6; i++) statuses.push((await call('POST', { target: `v${i}.example` }, { clientIp: `2001:db8:1:2::${i}` })).status);
    assert.deepEqual(statuses, [403, 403, 403, 403, 403, 429]);
    assert.equal((await call('POST', { target: 'v7.example' }, { clientIp: '2001:db8:1:3::1' })).status, 403);
  });

  it('shares a running scan and soon retries a failed one', async (t) => {
    webapi.reset();
    let runs = 0, finish, outcome = { status: 'error', error: 'timeout' };
    const slow = async () => { runs++; await new Promise((go) => { finish = go; }); return outcome; };
    const tickets = [await ticket('busy.example'), await ticket('busy.example')];
    const both = tickets.map((body) => call('POST', body, { scanner: slow }));
    for (let i = 0; i < 400 && !finish; i++) await new Promise((go) => setTimeout(go, 5));
    assert.ok(finish, 'the scan has started');
    await new Promise((go) => setTimeout(go, 30));
    finish();
    assert.deepEqual((await Promise.all(both)).map((r) => [r.status, r.body.result.error]), [[200, 'timeout'], [200, 'timeout']]);
    assert.equal(runs, 1);
    assert.equal((await call('POST', { target: 'busy.example' })).body.cached, true);
    const later = Date.now() + 61_000, body = await ticket('busy.example');
    t.mock.method(Date, 'now', () => later);
    assert.deepEqual([(await call('POST', body)).body.cached, (await call('POST', { target: 'busy.example' })).body.cached], [false, true]);
    await assert.rejects(call('POST', await ticket('crash.example'), { scanner: async () => { throw new Error('x'); } }));
    assert.equal((await call('POST', await ticket('crash.example'))).status, 200);          // a crash leaves nothing behind
  });

  it('refuses to run on Vercel without a secret', async (t) => {
    const { SCAN_SECRET, VERCEL } = process.env;
    t.after(() => { for (const [k, v] of Object.entries({ SCAN_SECRET, VERCEL })) if (v === undefined) delete process.env[k]; else process.env[k] = v; });
    const { default: handler } = await import('../api/scan.js');
    const get = async () => { const out = {}; await handler({ method: 'GET', headers: {}, socket: {} }, { writeHead: (s) => { out.status = s; }, end: (d) => { out.body = JSON.parse(d); } }); return out; };
    process.env.VERCEL = '1'; delete process.env.SCAN_SECRET;
    const bare = await get();
    assert.deepEqual([bare.status, /SCAN_SECRET/.test(bare.body.error)], [503, true]);
    process.env.SCAN_SECRET = 'x';
    assert.equal((await get()).status, 200);
  });

  it('applies the target policy', async () => {
    webapi.reset();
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

describe('cyclonedx inventory', () => {
  // tools/cbom_schema.py checks these documents against the official schema.
  const certificate = { subject_cn: 'x.example', subject: 'CN=x.example', issuer: 'CN=ca', not_before: '2026-01-01T00:00:00+00:00', not_after: '2027-01-01T00:00:00+00:00',
    key_type: 'ML-DSA-65', key_bits: null, key_post_quantum: true, signature_algorithm: 'sha256WithRSAEncryption', signature_post_quantum: false, sha256: 'ab'.repeat(32) };
  const group = (name, kind, supported = true) => ({ name, kind, supported });
  const tlsResult = { target: 'x.example', status: 'ok', scanned_at: '2026-06-01T00:00:00+00:00', http: { status: 200 }, assessment: { grade: 'A', verdict: 'Quantum-safe key exchange', default_group: 'X25519MLKEM768' },
    protocols: [{ id: 'TLS 1.1', supported: false }, { id: 'TLS 1.2', supported: true }, { id: 'TLS 1.3', supported: true }],
    tls13: { groups: [group('X25519MLKEM768', 'pq-hybrid'), group('MLKEM1024', 'pq'), group('X25519Kyber768Draft00', 'pq-draft'), group('x25519', 'classical'), group('secp521r1', 'classical', false)], ciphers: [registry.describeCipher(0x1302)] },
    tls12: { version: 'TLS 1.2', ciphers: [registry.describeCipher(0xc030), registry.describeCipher(0x000a)], curves: ['x25519'], kex_signature: 'rsa_pss_rsae_sha256' },
    http3: { group: 'x25519', kind: 'classical' }, certificate: { chain: [certificate, { error: 'x' }] } };
  const lost = { target: 'lost.example', status: 'error', error: 'timeout' };
  const make = (...results) => cbom({ generated_at: '2026-06-01T00:00:00+00:00', scanner_version: '1', results });
  const find = (doc, name) => doc.components.find((c) => c.name === name);
  const level = (doc, name) => find(doc, name).cryptoProperties.algorithmProperties.nistQuantumSecurityLevel;

  it('lists protocols, algorithms with their NIST level, and certificates', () => {
    const doc = make(tlsResult, lost);
    assert.deepEqual([doc.bomFormat, doc.specVersion, doc.services.length], ['CycloneDX', '1.6', 1]);
    assert.match(doc.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
    assert.deepEqual(['X25519MLKEM768', 'MLKEM1024', 'X25519Kyber768Draft00', 'x25519', 'ML-DSA-65', 'sha256WithRSAEncryption', 'AES-256-GCM', '3DES-CBC'].map((n) => level(doc, n)), [3, 5, undefined, 0, 3, 0, 5, 0]);
    assert.equal(find(doc, 'secp521r1'), undefined, 'refused groups are not in use');
    assert.deepEqual(find(doc, '3DES-CBC').properties, [{ name: 'qguard:weak', value: 'DES/3DES' }]);
    const suites = find(doc, 'TLS 1.3').cryptoProperties.protocolProperties.cipherSuites;
    assert.deepEqual([suites[0].name, suites[0].identifiers], ['TLS_AES_256_GCM_SHA384', ['0x13', '0x02']]);
    assert.deepEqual(find(doc, 'HTTP/3').cryptoProperties.protocolProperties.cryptoRefArray, ['algorithm/key-agree/x25519']);
    assert.deepEqual([doc.services[0].endpoints, doc.services[0].properties[0]], [['https://x.example'], { name: 'qguard:grade', value: 'A' }]);
  });

  it('only refers to things it contains, once each', () => {
    const second = { ...tlsResult, target: 'y.example:8443', http: null };
    const doc = make(tlsResult, second), defined = [...doc.components, ...doc.services].map((c) => c['bom-ref']);
    assert.equal(new Set(defined).size, defined.length);
    assert.deepEqual(doc.dependencies.map((d) => d.ref).filter((ref, i, all) => all.indexOf(ref) !== i), []);
    for (const { ref, dependsOn } of doc.dependencies) for (const r of [ref, ...dependsOn]) assert.ok(defined.includes(r), r);
    assert.deepEqual(doc.services[1].endpoints, ['tls://y.example:8443']);
    assert.equal(doc.components.filter((c) => c.name === 'x.example').length, 1, 'a shared certificate appears once');
  });

  it('covers SSH and IKEv2 scans', async () => {
    const sshd = await sshServer('SSH-2.0-x', { kex: ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'diffie-hellman-group14-sha1'], hostKeys: ['ssh-ed25519'], macs: ['hmac-sha2-256', 'none'] });
    const gateway = await ikeServer({ groups: [31], addke: [36] });
    try {
      const results = await Promise.all([`ssh://127.0.0.1:${sshd.port}`, `ike://127.0.0.1:${gateway.port}`].map((t) => scan(node, t, local)));
      const doc = make(...results);
      assert.deepEqual(['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'diffie-hellman-group14-sha1', 'ml-kem-768', 'curve25519'].map((n) => level(doc, n)), [3, undefined, 0, 3, 0]);
      assert.deepEqual(find(doc, 'IKEv2').cryptoProperties.protocolProperties.ikev2TransformTypes.ke, ['algorithm/kem/ml-kem-768', 'algorithm/key-agree/curve25519']);
      assert.equal(find(doc, 'built into AEAD'), undefined);
      assert.deepEqual(find(doc, 'none').properties, [{ name: 'qguard:weak', value: 'no integrity' }]);
      assert.deepEqual(doc.services.map((s) => s.endpoints[0].slice(0, 6)), ['ssh://', 'ike://']);
    } finally { await Promise.all([sshd.close(), gateway.close()]); }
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
    assert.match(f.mlkem_level.detail, /Strongest offered: ML-KEM-768 \(NIST category 3\)\. Chosen for modern clients: X25519MLKEM768 \(category 3\)\./);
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

describe('advice', () => {
  // Each setting was tried on the real server; TESTING.md says how.
  const advise = ({ groups = ['x25519'], chosen = 'x25519', tls13 = true, ...facts } = {}) => assess({
    protocols: [{ id: 'TLS 1.2', supported: true }, { id: 'TLS 1.3', supported: tls13 }],
    tls13: { groups: groups.map((name) => ({ name, kind: KIND[name], supported: true })), selected_pq_first: chosen, selected_pq_first_kind: KIND[chosen], ciphers: [] },
    tls12: { ciphers: [registry.describeCipher(0xc030)] }, certificate: { chain: [] }, ...facts }).advice;
  const KIND = { x25519: 'classical', X25519MLKEM768: 'pq-hybrid', X25519Kyber768Draft00: 'pq-draft' }, PQ = ['X25519MLKEM768', 'x25519'];
  const software = (facts) => advise(facts).settings.map((s) => s.software), stack = (...names) => ({ http: { status: 200, stack: names } });

  it('appears only when ML-KEM is missing', () => {
    assert.equal(advise({ groups: PQ, chosen: 'X25519MLKEM768' }), null);
    assert.ok(advise({ groups: PQ }), 'offered, but browsers do not get it');
    assert.ok(advise({ groups: ['X25519Kyber768Draft00', 'x25519'], chosen: 'X25519Kyber768Draft00' }), 'draft Kyber only');
    assert.equal(advise({ groups: PQ, modern_client: { version: null, group: null, kind: null, large_hello: 'ok', error: 'alert: handshake_failure' } }), null, 'another problem');
  });

  it('gives settings that fit the server', () => {
    assert.deepEqual(software(), ['nginx', 'Apache', 'HAProxy', 'Caddy']);
    assert.deepEqual([software(stack('Apache httpd')), software(stack('OpenResty (nginx)')), software(stack('Microsoft IIS'))], [['Apache'], ['nginx'], []]);
    assert.deepEqual([software({ service: 'SMTP STARTTLS' }), software({ port: 993 }), software({ service: 'LDAP StartTLS' })], [['Postfix'], ['Dovecot'], []]);
    const hosted = advise(stack('Cloudflare', 'nginx'));
    assert.match(hosted.text, /^Cloudflare answers for this site/);
    assert.deepEqual([hosted.settings, hosted.source], [[], null]);
    assert.match(advise({ tls13: false }).text, /^Turn on TLS 1\.3 first/);
  });

  it('covers SSH and IKEv2', () => {
    const ssh = (name, kex) => assessSsh({ ssh: { protocol_version: '2.0', software: name, kex: [{ name: kex, kind: kex.startsWith('mlkem') ? 'pq-hybrid' : 'classical' }], host_keys: [], ciphers: [], macs: [] } }).advice;
    assert.deepEqual(ssh('OpenSSH_8.9p1', 'curve25519-sha256').settings.map((s) => s.setting), ['KexAlgorithms ^mlkem768x25519-sha256']);
    assert.deepEqual(ssh('Cisco-1.25', 'curve25519-sha256').settings, []);
    assert.equal(ssh('OpenSSH_10.2', 'mlkem768x25519-sha256'), null);
    assert.match(assessIke({ ike: { ike_version: 'IKEv1' } }).advice.text, /^Move to IKEv2 first/);
  });
});

describe('interception', () => {
  const ders = (pem) => [...pem.matchAll(/-----BEGIN CERTIFICATE-----([^-]+)-----END/g)].map((m) => new Uint8Array(Buffer.from(m[1], 'base64')));
  const leaf = async (name, options) => x509.describe(ders(makeCert(name, options).cert)[0]);

  it('tells a made-up certificate from one a public authority issued', async () => {
    const box = await leaf('site.example', { issuer: 'Office Proxy CA' });
    assert.deepEqual(x509.interception(box, 'site.example', false, false), { issuer: 'Office Proxy CA', product: null });
    assert.equal(x509.interception(box, 'site.example', true, false), null);                    // the proof came with the handshake
    assert.equal(x509.interception(box, 'site.example', false, true), null);                    // a certificate authority of its own is expected
    assert.equal(x509.interception(box, 'other.example', false, false), null);                  // such boxes use the right name
    const real = await leaf('site.example', { issuer: 'Office Proxy CA', sct: true });
    assert.deepEqual([real.sct, box.sct, x509.interception(real, 'site.example', false, false)], [true, false, null]);
    assert.equal(x509.interception(await leaf('site.example'), 'site.example', false, false), null);                                     // self-signed: said elsewhere
    assert.equal(x509.interception(await leaf('site.example', { issuer: 'Old CA', days: -3 }), 'site.example', false, false), null);     // from before the logs
    for (const own of [false, true]) {
      assert.deepEqual(x509.interception(await leaf('site.example', { issuer: 'Zscaler Root CA' }), 'site.example', false, own), { issuer: 'Zscaler Root CA', product: 'Zscaler' });
    }
    for (const none of [undefined, { error: 'x' }]) assert.equal(x509.interception(none, 'site.example', false, false), null);
  });

  it('reads the proof from the handshake', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'qguard-'));
    const proof = Buffer.from('00001180' + '0012' + '0007' + '0005' + '0003616263', 'hex');     // for TLS 1.2 and TLS 1.3 servers
    const { key, cert } = makeCert();
    writeFileSync(join(dir, 'server.pem'), key + cert);
    writeFileSync(join(dir, 'info.pem'), `-----BEGIN SERVERINFOV2 FOR CT-----\n${proof.toString('base64')}\n-----END SERVERINFOV2 FOR CT-----\n`);
    try {
      // Only the step that reads the certificate: s_server answers one connection at a time.
      const tls13 = (s) => s.exchange({ groups: [0x001d] }), tls12 = (s) => s.legacy(0x0303), info = ['-serverinfo', 'info.pem'];
      for (const [step, args, logged] of [[tls13, info, true], [tls12, info, true], [tls13, [], false], [tls12, [], false]]) {
        const probe = netmod.createServer().listen(0, '127.0.0.1');
        await new Promise((resolve) => probe.once('listening', resolve));
        const { port } = probe.address();
        await new Promise((resolve) => probe.close(resolve));
        const server = spawn('openssl', ['s_server', '-accept', `127.0.0.1:${port}`, '-cert', 'server.pem', '-www', ...args], { cwd: dir, stdio: 'ignore' });
        const missing = await new Promise((resolve) => { server.once('error', () => resolve(true)); setTimeout(() => resolve(false), 400); });
        if (missing) return t.skip('needs the openssl command');
        const scanner = new Scanner(node, { host: 'localhost', port, ...local });
        scanner.address = '127.0.0.1';
        try { assert.ok(await step(scanner)); } finally { server.kill(); }
        assert.equal(scanner.logged, logged);
      }
    } finally { rmSync(dir, { recursive: true }); }
  });

  it('gives no grade when something else answered', async () => {
    const server = await tlsServer(makeCert('localhost', { issuer: 'Zscaler Intermediate Root CA' }));
    try {
      const r = await scan(node, `localhost:${server.port}`, local), a = r.assessment;
      assert.deepEqual([a.grade, a.verdict, a.answer, a.advice], ['?', 'Not measured', { value: 'unknown', text: "Can't tell" }, null]);
      assert.deepEqual([a.findings[0].title, a.findings[0].severity], ['The connection was intercepted', 'warn']);
      assert.match(a.summary, /^Zscaler answered instead of the site/);
      const args = ['bin/qguard.mjs', `localhost:${server.port}`, '--allow-private', '--any-port'];
      const failed = await run(process.execPath, args).then(() => null, (err) => err);
      assert.equal(failed?.code, 1);
      assert.match(failed.stdout, /\?   Can't tell .*\n    Why: Zscaler answered.*\n.*issued by "Zscaler Intermediate Root CA"\n    Try: /);
      assert.match((await run(process.execPath, [...args, '--ignore-errors'])).stdout, /Can't tell/);
    } finally { await server.close(); }
  });
});

describe('grading of what browsers really get', () => {
  const chain = (over = {}) => [{ subject_cn: 'x', key_type: 'RSA', key_bits: 2048, key_post_quantum: false, signature_algorithm: 'sha256WithRSAEncryption',
    signature_post_quantum: false, not_after: new Date(Date.now() + 90 * 86400e3).toISOString(), self_signed: false, is_ca: false, ...over }];
  /** A scan result with nothing wrong, plus the given changes. */
  function healthy({ tls12 = {}, tls13 = {}, certs = chain(), ...rest } = {}) {
    const groups = [['X25519MLKEM768', 'pq-hybrid'], ['SecP384r1MLKEM1024', 'pq-hybrid'], ['x25519', 'classical']];
    return {
      address: '192.0.2.1', protocols: ['TLS 1.2', 'TLS 1.3'].map((id) => ({ id, supported: true })), http: { http3: true, status: 200, hsts: 'x' },
      tls13: { groups: groups.map(([name, kind]) => ({ name, kind, supported: true, verified: kind === 'classical' ? null : true })), selected_pq_first: 'X25519MLKEM768',
        selected_pq_first_kind: 'pq-hybrid', pq_enforced: true, ciphers: [registry.describeCipher(0x1302)], pq_handshake: { group: 'X25519MLKEM768', verified: true, error: null }, ...tls13 },
      tls12: { ciphers: [registry.describeCipher(0xc030)], curves: ['x25519'], dh_bits: null, kex_signature: 'rsa_pss_rsae_sha256', downgrade_marker: true, ...tls12 },
      certificate: { trusted: true, trust_error: null, chain: certs }, key_reuse: false, other_addresses: null,
      http3: { port: 443, group: 'X25519MLKEM768', kind: 'pq-hybrid', error: null },
      modern_client: { version: 'TLS 1.3', group: 'X25519MLKEM768', kind: 'pq-hybrid', large_hello: 'ok', error: null }, ...rest,
    };
  }
  const look = (over) => { const a = assess(healthy(over)); return { grade: a.grade, titles: a.findings.filter((f) => ['warn', 'bad'].includes(f.severity)).map((f) => f.title),
    status: Object.fromEntries(a.features.map((f) => [f.id, f.status])), a }; };

  it('answers plainly, and says what it cannot see', () => {
    const says = (over) => { const { answer } = assess(healthy(over)); return [answer.value, answer.text]; };
    const classical = { version: 'TLS 1.3', group: 'x25519', kind: 'classical', large_hello: 'ok', error: null };
    const none = { groups: [{ name: 'x25519', kind: 'classical', supported: true }], selected_pq_first: 'x25519', selected_pq_first_kind: 'classical', pq_enforced: false, pq_handshake: null };
    const broken = { ciphers: [registry.describeCipher(0xc030), registry.describeCipher(0x0002)] };
    assert.deepEqual(says(), ['yes', 'Yes, for current browsers']);
    assert.deepEqual(says({ http: null }), ['yes', 'Yes, for current clients']);
    assert.deepEqual(says({ certs: chain({ key_type: 'ML-DSA-65', key_bits: null, key_post_quantum: true, signature_algorithm: 'ML-DSA-65', signature_post_quantum: true }) }), ['yes', 'Yes']);
    assert.deepEqual(says({ modern_client: classical }), ['partly', 'Partly']);
    assert.deepEqual(says({ http3: { port: 443, group: 'x25519', kind: 'classical', error: null } }), ['partly', 'Partly']);
    assert.deepEqual(says({ modern_client: classical, tls13: none }), ['no', 'No']);
    assert.deepEqual(says({ tls12: broken }), ['partly', 'Partly, and insecure today']);
    assert.deepEqual(says({ tls12: broken, modern_client: classical }), ['no', 'No, and insecure today']);
    const limits = (stack) => assess(healthy({ http: { status: 200, stack } })).limits;
    assert.match(limits(['Cloudflare', 'nginx'])[0], /^Cloudflare answers visitors for this site\. .* cannot be seen from outside/);
    assert.match(limits(['nginx'])[0], /^If a proxy or load balancer answers here/);
    assert.match(limits([])[1], /^Only this one address was checked/);
    assert.doesNotMatch(JSON.stringify(assess(healthy())), /cannot be decrypted/);              // true only for clients with ML-KEM
  });

  it('has nothing to say against a healthy server', () => {
    const { grade, titles, status } = look();
    assert.deepEqual([grade, titles], ['A', []]);
    assert.deepEqual([status.pq_kex, status.pq_default, status.large_hello, status.http3_pq, status.forward_secrecy], ['yes', 'yes', 'yes', 'yes', 'yes']);
  });

  it('holds back a server that browsers do not reach with ML-KEM', () => {
    const classical = { version: 'TLS 1.3', group: 'x25519', kind: 'classical', large_hello: 'ok', error: null };
    let r = look({ modern_client: classical });
    assert.deepEqual([r.grade, r.titles, r.a.default_group], ['B', ['Server prefers a classical group'], 'x25519']);
    const only1024 = healthy().tls13.groups.slice(1);
    r = look({ modern_client: classical, tls13: { groups: only1024, selected_pq_first: 'SecP384r1MLKEM1024' } });
    assert.deepEqual([r.grade, r.titles, r.status.cnsa2, r.status.pq_default], ['B', ['Current browsers get a classical key exchange'], 'yes', 'no']);
    r = look({ modern_client: { version: null, group: null, kind: null, large_hello: 'ok', error: 'alert: handshake_failure' } });
    assert.deepEqual([r.grade, r.titles], ['B', ['Current browsers cannot connect']]);
    r = look({ modern_client: { version: null, group: null, kind: null, large_hello: null, error: 'timeout' } });      // not measured: no penalty
    assert.deepEqual([r.grade, r.titles, r.status.large_hello], ['A', [], 'unknown']);
  });

  it('reports requests that break in transit', () => {
    const client = healthy().modern_client;
    for (const [large_hello, title, status] of [['split', 'Breaks when the ClientHello arrives in pieces', 'partial'], ['size', 'Rejects a ClientHello with an ML-KEM key share', 'no']]) {
      const r = look({ modern_client: { ...client, large_hello } });
      assert.deepEqual([r.grade, r.titles, r.status.large_hello], ['B', [title], status]);
    }
  });

  it('does not call a server quantum-safe when its visitors are not', () => {
    const { modern_client: client, tls13: { pq_handshake } } = healthy(), classical = { ...client, group: 'x25519', kind: 'classical' };
    for (const [over, summary] of [
      [{ modern_client: { ...client, large_hello: 'size' } }, /offered but does not complete/],
      [{ tls13: { pq_handshake: { ...pq_handshake, verified: false, error: 'x' } } }, /offered but does not complete/],
      [{ modern_client: classical }, /browsers get a classical one/],
      [{ modern_client: { ...classical, version: null, group: null, kind: null, error: 'alert: handshake_failure' } }, /browsers cannot connect/],
      [{ http3: { port: 443, group: 'x25519', kind: 'classical', error: null } }, /some browser connections stay classical/]]) {
      const { a, status } = look(over);
      assert.deepEqual([a.grade, a.verdict], ['B', 'Partly quantum-safe']);
      assert.match(a.summary, summary);
      const works = /stay classical/.test(a.summary);
      assert.equal(a.findings.some((f) => f.title.startsWith('Modern clients get')), works);
      assert.equal(status.pq_default === 'yes', works);
    }
    assert.equal(look({ modern_client: { ...client, large_hello: 'split' } }).a.verdict, 'Quantum-safe key exchange');   // whoever connects is protected
  });

  it('compares HTTP/3 and other addresses with the main answer', () => {
    let r = look({ http3: { port: 443, group: 'x25519', kind: 'classical', error: null } });
    assert.deepEqual([r.grade, r.titles, r.status.http3_pq], ['B', ['Post-quantum protection is lost over HTTP/3'], 'no']);
    r = look({ http3: { port: 443, group: null, kind: null, error: 'no answer' } });
    assert.deepEqual([r.grade, r.titles, r.status.http3_pq], ['A', [], 'unknown']);
    assert.equal(look({ http: null, http3: null }).status.http3_pq, undefined);
    const other = (over) => [{ address: '192.0.2.2', answered: true, group: 'x25519', kind: 'classical', error: null, ...over }];
    r = look({ other_addresses: other() });
    assert.deepEqual([r.grade, r.titles, r.status.pq_default], ['B', ['Server addresses are set up differently'], 'partial']);
    assert.match(r.a.findings[0].detail, /192\.0\.2\.1 gives current browsers X25519MLKEM768, but 192\.0\.2\.2 gives x25519/);
    assert.equal(look({ other_addresses: other({ group: 'X25519MLKEM768', kind: 'pq-hybrid' }) }).grade, 'A');
    assert.equal(look({ other_addresses: other({ answered: false, group: null, kind: null }) }).grade, 'A');            // unreachable says nothing
  });

  it('notes a broken extra group, reused keys and a missing downgrade marker', () => {
    const groups = healthy().tls13.groups.map((g) => (g.name === 'SecP384r1MLKEM1024' ? { ...g, verified: false } : g));
    let r = look({ tls13: { groups } });
    assert.deepEqual([r.titles, r.status.pq_kex], [['Advertised but not working: SecP384r1MLKEM1024'], 'partial']);
    r = look({ key_reuse: true });
    assert.deepEqual([r.titles, r.status.forward_secrecy], [['Key exchange keys are reused'], 'partial']);
    r = look({ tls12: { downgrade_marker: false } });
    assert.deepEqual(r.titles, ['Downgrade protection is missing']);
    assert.ok(!r.a.findings.some((f) => /stops an attacker forcing/.test(f.detail)));
  });

  it('does not give an A to keys that are breakable without a quantum computer', () => {
    const suite = (code) => [registry.describeCipher(code)];
    assert.equal(look({ tls12: { dh_bits: 2048 } }).grade, 'A');
    assert.equal(look({ tls12: { dh_bits: 1024 } }).grade, 'B');
    assert.equal(look({ tls12: { dh_bits: 512 } }).grade, 'F');
    assert.equal(look({ certs: chain({ key_bits: 1024 }) }).grade, 'B');
    assert.equal(look({ certs: chain({ key_bits: 512 }) }).grade, 'F');
    assert.equal(look({ certs: chain({ signature_algorithm: 'sha1WithRSAEncryption' }) }).grade, 'B');
    const ca = (over) => [...chain(), ...chain({ subject_cn: 'CA', is_ca: true, ...over })];
    assert.equal(look({ certs: ca({ key_bits: 1024 }) }).grade, 'B');                  // an intermediate is as good a target
    assert.equal(look({ certs: ca({ signature_algorithm: 'sha1WithRSAEncryption', self_signed: true }) }).grade, 'A');   // a root's own signature is not used
    assert.equal(look({ tls12: { ciphers: suite(0x009d) } }).grade, 'B');              // no forward secrecy at all
    assert.equal(look({ tls12: { ciphers: [...suite(0xc030), ...suite(0x009d)] } }).grade, 'A');
    assert.ok(look({ tls12: { kex_signature: 'ecdsa_sha1' } }).titles.some((t) => /signed with SHA-1/.test(t)));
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
    const r = await check({}, false, { ...node, resolve: async () => ['127.0.0.1'] });   // on some machines localhost is ::1 too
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
      assert.deepEqual(r.modern_client, { version: 'TLS 1.3', group: 'X25519MLKEM768', kind: 'pq-hybrid', large_hello: 'ok', error: null });
      assert.ok(r.tls13.groups.filter((g) => g.supported && g.kind !== 'classical').every((g) => g.verified === true));
      assert.deepEqual([r.tls12.downgrade_marker, r.key_reuse, r.other_addresses], [true, false, null]);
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

  const PQ = { ecdhCurve: 'X25519MLKEM768:X25519' };
  /** Scan a healthy post-quantum server through a proxy with one fault. */
  const faulty = async (fault, options = {}, net = node) => {
    const server = await tlsServer(pem, { ...PQ, ...options }), proxy = await faultyProxy(server.port, fault);
    open.push(server, proxy);
    return scan(net, `localhost:${proxy.port}`, local);
  };
  const titles = (r) => r.assessment.findings.map((f) => f.title);
  const hasMlkem = (() => { try { tls.createSecureContext(PQ); return true; } catch { return false; } })();
  const pqOnly = { skip: hasMlkem ? false : 'this Node build has no ML-KEM TLS groups' };

  it('finds servers that break on a browser-sized ClientHello', pqOnly, async () => {
    let r = await faulty('reads-once');
    assert.deepEqual([r.modern_client.large_hello, r.tls13.pq_handshake.verified], ['split', true]);
    assert.ok(titles(r).includes('Breaks when the ClientHello arrives in pieces'));
    r = await faulty('drops-large');
    assert.deepEqual([r.modern_client.large_hello, r.tls13.pq_handshake.verified], ['size', false]);
    assert.ok(titles(r).includes('Rejects a ClientHello with an ML-KEM key share'));
    r = await faulty('reads-once', { maxVersion: 'TLSv1.2' });                         // also matters without ML-KEM
    assert.deepEqual([r.modern_client.large_hello, r.modern_client.version, r.modern_client.group], ['split', 'TLS 1.2', null]);
    let connections = 0;
    const capped = { ...node, maxConnections: 40, connect: (...args) => { connections++; return node.connect(...args); } };
    // With few connections the old cipher suites must not use up the ones that prove the key exchange is broken.
    // Localhost answers too fast to show that, so every connection takes as long as it would on the internet.
    const far = { ...capped, maxParallel: 6, connect: async (...args) => { await new Promise((done) => setTimeout(done, 40)); return capped.connect(...args); } };
    const many = { ecdhCurve: 'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384:P-521:X448' };
    for (const [fault, hello] of [['drops-large', 'size'], ['bad-kem', 'ok']]) {
      connections = 0;
      r = await faulty(fault, many, far);
      assert.deepEqual([r.modern_client.large_hello, r.tls13.pq_handshake.verified], [hello, false], fault);
      assert.deepEqual([r.tls13.ciphers.length, r.truncated], [3, undefined], 'nothing on the TLS 1.3 side is cut short');
      assert.ok(r.tls12.curves.includes(r.tls12.default_curve), 'the default curve is known without asking again');
      assert.ok(connections <= 40, `${connections} connections`);
    }
  });

  it('does not mistake a mail server or an unknown name for a broken one', pqOnly, async () => {
    let r = await faulty('not-http');                                                  // Dovecot refuses the web's protocol names
    assert.deepEqual([r.modern_client.group, r.modern_client.error, r.tls13.pq_handshake.verified, r.http], ['X25519MLKEM768', null, true, null]);
    assert.ok(!titles(r).includes('Current browsers cannot connect'));
    assert.equal(r.certificate.trust_error, 'self-signed certificate');
    r = await faulty('no-name', { ecdhCurve: 'auto' });                                // Go servers do this, with and without ML-KEM
    assert.deepEqual([r.modern_client.large_hello, r.modern_client.group, r.tls13.pq_handshake.verified], ['ok', null, null]);
    assert.ok(!titles(r).includes('Rejects a ClientHello with an ML-KEM key share'));
    assert.match(r.assessment.findings.find((f) => f.title === 'Current browsers cannot connect').detail, /no certificate for this name/);
    assert.equal(r.assessment.grade, 'B');
  });

  it('judges the certificate of a server that does not speak HTTP', async () => {
    const server = await tlsServer(makeCert('localhost', { issuer: 'Unknown CA' })), proxy = await faultyProxy(server.port, 'not-http');
    open.push(server, proxy);
    const reply = await node.httpHead('127.0.0.1', proxy.port, 'localhost', 'test', 3000);
    assert.deepEqual([reply.status, reply.trust.authorized], [null, false]);
  });

  it('does not blame the server for a lossy connection', pqOnly, async () => {
    const [lossy, clean] = [await faulty('lossy'), await check(PQ)];
    const facts = (r) => [versions(r), supported(r.tls13.groups), r.tls13.ciphers.length, r.tls12.ciphers.length, r.tls12.curves, r.tls13.pq_handshake, r.modern_client];
    assert.deepEqual(facts(lossy), facts(clean));
    const noWeb = { ...node, httpHead: undefined };                                    // Node's own hello is large too and would be counted
    assert.equal((await faulty('late', {}, noWeb)).modern_client.large_hello, 'ok');   // two failures, then it works
    const late = await faulty('late-1024', { ecdhCurve: 'X25519MLKEM768:SecP384r1MLKEM1024:X25519' });
    assert.deepEqual(late.tls13.groups.filter((g) => g.verified != null).map((g) => [g.name, g.verified]),
      [['X25519MLKEM768', true], ['SecP384r1MLKEM1024', true]]);
  });

  it('finds a broken ML-KEM exchange, a missing downgrade marker and reused keys', pqOnly, async () => {
    let r = await faulty('bad-kem');
    assert.deepEqual([r.tls13.pq_handshake.verified, r.modern_client.large_hello, r.modern_client.group], [false, 'ok', 'X25519MLKEM768']);
    assert.match(r.tls13.pq_handshake.error, /shared secrets differ/);
    assert.equal(r.certificate.source, 'handshake');                                  // read over a classical handshake instead
    r = await faulty('no-marker');
    assert.equal(r.tls12.downgrade_marker, false);
    assert.ok(titles(r).includes('Downgrade protection is missing'));
    r = await faulty('reuse');
    assert.equal(r.key_reuse, true);
    assert.ok(titles(r).includes('Key exchange keys are reused'));
  });

  it('separates what browsers get from what the server supports', pqOnly, async () => {
    let r = await check({ ecdhCurve: 'SecP384r1MLKEM1024:X25519' });
    assert.deepEqual([r.tls13.selected_pq_first, r.modern_client.group, r.assessment.default_group], ['SecP384r1MLKEM1024', 'x25519', 'x25519']);
    assert.equal(r.tls13.pq_handshake.verified, true);
    assert.ok(titles(r).includes('Current browsers get a classical key exchange'));
    r = await check({ ecdhCurve: 'MLKEM1024', minVersion: 'TLSv1.3' });
    assert.equal(r.modern_client.error, 'alert: handshake_failure');
    assert.ok(titles(r).includes('Current browsers cannot connect'));
  });

  it('verifies a server that only speaks ChaCha20-Poly1305', pqOnly, async () => {
    const r = await check({ ...PQ, minVersion: 'TLSv1.3', ciphers: 'TLS_CHACHA20_POLY1305_SHA256' });
    assert.deepEqual([r.tls13.pq_handshake.verified, r.connection.cipher, r.certificate.source], [true, 'TLS_CHACHA20_POLY1305_SHA256', 'handshake']);
  });

  it('repeats a lost web request, which also decides on trust', async () => {
    let lost = 0, asked = 0;
    const net = { ...node, httpHead: (...args) => (asked++ < lost ? null : node.httpHead(...args)) };
    const server = await tlsServer(makeCert('localhost', { issuer: 'Unknown CA' }));             // only the platform can tell
    open.push(server);
    for (const [losses, requests, status, trusted] of [[0, 1, 200, false], [1, 2, 200, false], [2, 2, undefined, null]]) {
      [lost, asked] = [losses, 0];
      const r = await scan(net, `localhost:${server.port}`, local);
      assert.deepEqual([asked, r.http?.status, r.certificate.trusted], [requests, status, trusted], `${losses} lost`);
    }
  });

  it('checks HTTP/3 and every other address', pqOnly, async () => {
    const server = await tlsServer(pem, { ...PQ, altSvc: 'self' }), classical = await tlsServer(pem, { ecdhCurve: 'X25519' });
    const quic = await quicServer(server.port, 0x1d);
    open.push(server, classical, quic);
    let r = await scan(node, `localhost:${server.port}`, local);
    assert.deepEqual(r.http3, { port: server.port, group: 'x25519', kind: 'classical', error: null });
    assert.ok(titles(r).includes('Post-quantum protection is lost over HTTP/3'));
    const elsewhere = { ...node, udpExchange: () => { throw new Error('must not be sent'); } };
    for (const altSvc of ['h3="other.example:443"', 'h3=":22"']) {                    // the header must not steer us
      const odd = await tlsServer(pem, { ...PQ, altSvc });
      open.push(odd);
      r = await scan(elsewhere, `localhost:${odd.port}`, local);
      assert.deepEqual([r.status, r.http3], ['ok', null], altSvc);
    }
    const two = { ...node, resolve: async () => ['127.0.0.1', '127.0.0.2', '127.0.0.3'],
      connect: (address, port, ms) => (address === '127.0.0.3' ? Promise.reject(new Error('unreachable')) : node.connect('127.0.0.1', address === '127.0.0.2' ? classical.port : port, ms)) };
    r = await scan(two, `localhost:${server.port}`, local);
    assert.deepEqual(r.other_addresses.map((a) => [a.address, a.answered, a.group]), [['127.0.0.2', true, 'x25519'], ['127.0.0.3', false, null]]);
    assert.ok(titles(r).includes('Server addresses are set up differently'));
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

  it('does not wait for ever for a server that drips bytes', { timeout: 10_000 }, async () => {
    const drip = netmod.createServer((socket) => {
      socket.on('error', () => {});
      socket.write(Buffer.from([0x16, 3, 3, 0x40, 0]));                  // a record of 16 KB, one byte at a time
      const stop = Date.now() + 5000;                                     // ends by itself if the scanner does not give up
      const timer = setInterval(() => { if (Date.now() < stop) socket.write(Buffer.from([2])); else socket.destroy(); }, 50);
      socket.on('close', () => clearInterval(timer));
    });
    await new Promise((resolve) => drip.listen(0, '127.0.0.1', resolve));
    const r = await scan(node, `127.0.0.1:${drip.address().port}`, { allowPrivate: true, timeoutMs: 200 });
    await new Promise((resolve) => { drip.close(resolve); drip.closeAllConnections?.(); });
    assert.match(r.error, /No TLS handshake succeeded \(timeout\)/);
  });

  it('stops in time, and then gives no half answer', async () => {
    const server = await tlsServer(pem, {});
    open.push(server);
    const late = await scan(node, `localhost:${server.port}`, { ...local, deadlineMs: -1 });
    assert.deepEqual([late.status, late.assessment], ['error', undefined]);
    assert.match(late.error, /too slowly/);
    class Halfway extends Scanner { async modernClient() { const out = await super.modernClient(); this.end = 0; return out; } }
    const half = await new Halfway(node, { host: 'localhost', port: server.port, ...local }).run();
    assert.match(half.error, /too slowly/);
    class Nearly extends Scanner { async handshake(...args) { const out = await super.handshake(...args); this.end = 0; return out; } }
    const nearly = await new Nearly(node, { host: 'localhost', port: server.port, ...local }).run();
    assert.deepEqual([nearly.status, nearly.truncated, nearly.assessment.answer.value], ['ok', true, (await check({})).assessment.answer.value]);
    assert.match(nearly.assessment.limits.at(-1), /stopped before its last checks/);
  });

  it('asks a resolver with hiccups again', async () => {
    const server = await tlsServer(pem, {});
    open.push(server);
    let asked = 0;
    const fail = (code, times) => ({ ...node, resolve: async (host) => { if (asked++ < times) throw Object.assign(new Error(code), { code }); return node.resolve(host); } });
    assert.equal((await scan(fail('EAI_AGAIN', 1), `localhost:${server.port}`, local)).status, 'ok');
    asked = 0;
    assert.match((await scan(fail('ENOTFOUND', 9), `localhost:${server.port}`, local)).error, /DNS lookup failed: ENOTFOUND/);
    assert.equal(asked, 1);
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
