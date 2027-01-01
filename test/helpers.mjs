// Test fixtures: a self-signed certificate and small loopback servers.
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import net from 'node:net';
import tls from 'node:tls';

import { ascii, concat, random, u16, u32, vec } from '../src/bytes.js';
import * as mlkem from '../src/mlkem.js';
import { initialKeys } from '../src/quicprobe.js';

const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  const len = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 255];
  return Buffer.concat([Buffer.from([tag, ...len]), body]);
};
const oid = (hex) => der(0x06, Buffer.from(hex, 'hex'));
const utc = (date) => der(0x17, Buffer.from(date.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));

/** ECDSA P-256 certificate for `name`, self-signed unless `issuer` names someone else; returns PEM key and cert. */
export function makeCert(name = 'localhost', { days = 30, issuer = name, sct = false } = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const algorithm = der(0x30, oid('2a8648ce3d040302'));                              // ecdsa-with-SHA256
  const dn = (cn) => der(0x30, der(0x31, der(0x30, oid('550403'), der(0x0c, Buffer.from(cn)))));
  const now = Date.now();
  const san = der(0x30, oid('551d11'), der(0x04, der(0x30, der(0x82, Buffer.from(name)))));
  const logged = sct ? der(0x30, oid('2b06010401d679020402'), der(0x04, der(0x04, Buffer.from('proof')))) : Buffer.alloc(0);
  const tbs = der(0x30, der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.concat([Buffer.from([1]), crypto.randomBytes(8)])),
    algorithm, dn(issuer), der(0x30, utc(new Date(now - 40 * 86400e3)), utc(new Date(now + days * 86400e3))), dn(name),
    publicKey.export({ type: 'spki', format: 'der' }), der(0xa3, der(0x30, san, logged)));
  const signature = crypto.sign('sha256', tbs, privateKey);
  const cert = der(0x30, tbs, algorithm, der(0x03, Buffer.from([0]), signature));
  return {
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    cert: `-----BEGIN CERTIFICATE-----\n${cert.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`,
  };
}

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
/** net.Server.close() waits for open sockets; remember them so close can end them. */
const sockets = new WeakMap();
function track(server) {
  const open = new Set();
  sockets.set(server, open);
  server.on('connection', (socket) => { open.add(socket); socket.on('close', () => open.delete(socket)); });
}
const shut = (server) => new Promise((resolve) => { server.close(resolve); for (const socket of sockets.get(server)) socket.destroy(); });
const httpReply = (altSvc) => `HTTP/1.1 200 OK\r\nServer: nginx/1.27\r\nAlt-Svc: ${altSvc}; ma=86400\r\nStrict-Transport-Security: max-age=600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`;

/** TLS server answering every request with a canned HTTP reply. smtp: true (STARTTLS) or 'plain' (not offered). */
export async function tlsServer(pem, { altSvc = 'h3=":443"', ...options } = {}, smtp = false) {
  const settings = { ...pem, ...options };
  const onSecure = (socket) => { socket.on('error', () => {}); socket.on('data', () => socket.end(httpReply(altSvc === 'self' ? `h3=":${socket.localPort}"` : altSvc))); };
  let server;
  if (!smtp) {
    server = tls.createServer(settings, onSecure);
    server.on('tlsClientError', () => {});
  } else {
    const context = tls.createSecureContext(settings);
    server = net.createServer((socket) => {
      socket.on('error', () => {});
      socket.write('220 mail.test ESMTP Postfix\r\n');
      let text = '';
      const onData = (chunk) => {
        text += chunk.toString('latin1');
        for (let nl = text.indexOf('\n'); nl >= 0; nl = text.indexOf('\n')) {
          const line = text.slice(0, nl).trim().toUpperCase();
          text = text.slice(nl + 1);
          if (line.startsWith('EHLO')) socket.write(smtp === 'plain' ? '250-mail.test\r\n250 SIZE 1000\r\n' : '250-mail.test\r\n250-SIZE 1000\r\n250 STARTTLS\r\n');
          else if (line === 'STARTTLS' && smtp !== 'plain') {
            socket.removeListener('data', onData);
            socket.write('220 Ready to start TLS\r\n');
            const secure = new tls.TLSSocket(socket, { isServer: true, secureContext: context });
            secure.on('error', () => {});
            return;
          } else socket.write('502 unknown\r\n');
        }
      };
      socket.on('data', onData);
    });
  }
  track(server);
  return { port: await listen(server), close: () => shut(server) };
}

const nameList = (names) => { const text = Buffer.from(names.join(',')); const len = Buffer.alloc(4); len.writeUInt32BE(text.length); return Buffer.concat([len, text]); };
const sshString = (data) => vec(typeof data === 'string' ? ascii(data) : new Uint8Array(data), 4);
const sshPacket = (payload) => { const pad = 8 - ((payload.length + 5) % 8) + 4; return concat(u32(payload.length + pad + 1), Uint8Array.of(pad), payload, new Uint8Array(pad)); };
const mpint = (buf) => sshString(buf[0] & 0x80 ? Buffer.concat([Buffer.from([0]), buf]) : buf);
const SSH_KEYS = {
  'ssh-ed25519': () => { const k = crypto.generateKeyPairSync('ed25519'); return [k.privateKey, concat(sshString('ssh-ed25519'), sshString(k.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32))), null]; },
  'rsa-sha2-512': (bits) => { const k = crypto.generateKeyPairSync('rsa', { modulusLength: bits }), { n, e } = k.publicKey.export({ format: 'jwk' });
    return [k.privateKey, concat(sshString('ssh-rsa'), mpint(Buffer.from(e, 'base64url')), mpint(Buffer.from(n, 'base64url'))), 'sha512']; },
  'ecdsa-sha2-nistp256': () => { const k = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    return [k.privateKey, concat(sshString('ecdsa-sha2-nistp256'), sshString('nistp256'), sshString(k.publicKey.export({ type: 'spki', format: 'der' }).subarray(-65))), 'sha256']; },
};
/**
 * SSH server that sends a banner and a KEXINIT, and completes mlkem768x25519-sha256
 * with a signed reply. fault: 'secret' (computes a different shared secret) or
 * 'close' (hangs up when the key exchange starts).
 */
export async function sshServer(banner, { kex = [], hostKeys = ['ssh-ed25519'], ciphers = ['aes256-gcm@openssh.com'], macs = ['hmac-sha2-256'],
  clientCiphers = ciphers, clientMacs = macs, rsaBits = 2048, fault = null } = {}) {
  const init = new Uint8Array(Buffer.concat([Buffer.from([20]), Buffer.alloc(16),
    ...[kex, hostKeys, clientCiphers, ciphers, clientMacs, macs, ['none'], ['none'], [], []].map(nameList), Buffer.alloc(5)]));
  const keys = Object.fromEntries(hostKeys.filter((k) => SSH_KEYS[k]).map((k) => [k, SSH_KEYS[k](rsaBits)]));
  const server = net.createServer((socket) => {
    socket.on('error', () => {});
    socket.write(concat(ascii(`Welcome\r\n${banner}\r\n`), sshPacket(init)));
    let data = Buffer.alloc(0), clientId = null, clientInit = null;
    socket.on('data', (chunk) => {
      data = Buffer.concat([data, chunk]);
      if (clientId === null) {
        const nl = data.indexOf(10);
        if (nl < 0) return;
        clientId = data.subarray(0, nl).toString('latin1').trim();
        data = data.subarray(nl + 1);
      }
      while (data.length >= 5 && data.length >= 4 + data.readUInt32BE(0)) {
        const size = data.readUInt32BE(0), body = Buffer.from(data.subarray(5, 4 + size - data[4]));
        data = data.subarray(4 + size);
        if (fault === 'close') return socket.destroy();
        if (body[0] === 20) { clientInit = body; continue; }
        if (body[0] !== 30) return socket.destroy();
        const wanted = clientInit.subarray(17), kexLen = wanted.readUInt32BE(0);
        const algorithm = wanted.subarray(8 + kexLen, 8 + kexLen + wanted.readUInt32BE(4 + kexLen)).toString();
        const [key, blob, digest] = keys[algorithm], sent = body.subarray(5);
        const { ciphertext, sharedSecret } = mlkem.encapsulate(768, new Uint8Array(sent.subarray(0, 1184)));
        const mine = crypto.generateKeyPairSync('x25519');
        const peer = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), sent.subarray(1184)]), format: 'der', type: 'spki' });
        const reply = concat(ciphertext, new Uint8Array(mine.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32)));
        const sha = (...parts) => crypto.createHash('sha256').update(concat(...parts)).digest();
        const secret = sha(fault === 'secret' ? random(32) : sharedSecret, crypto.diffieHellman({ privateKey: mine.privateKey, publicKey: peer }));
        const hash = sha(...[clientId, banner, clientInit, init, blob, sent, reply, secret].map(sshString));
        let raw = crypto.sign(digest, hash, key);
        if (algorithm.startsWith('ecdsa')) { const rs = crypto.sign(digest, hash, { key, dsaEncoding: 'ieee-p1363' }); raw = concat(mpint(rs.subarray(0, 32)), mpint(rs.subarray(32))); }
        socket.write(sshPacket(concat(Uint8Array.of(31), sshString(blob), sshString(reply), sshString(concat(sshString(algorithm), sshString(raw))))));
      }
    });
  });
  track(server);
  return { port: await listen(server), close: () => shut(server) };
}

/**
 * A TCP proxy in front of a healthy TLS server that misbehaves in one way:
 *   'reads-once'  gives up unless the whole ClientHello is in the first read
 *   'drops-large' hangs up on any ClientHello over 1000 bytes
 *   'lossy'       drops each small hello the first time and every other large one
 *   'bad-kem'     damages the server's ML-KEM ciphertext
 *   'no-marker'   erases the TLS 1.3 downgrade marker
 *   'reuse'       always presents the same X25519 key in TLS 1.2
 *   'late'        drops the first two hellos over 1000 bytes, then behaves
 *   'late-1024'   drops the first two hellos that carry a SecP384r1MLKEM1024 key
 */
export async function faultyProxy(port, fault) {
  const seen = new Set();
  let large = 0;
  const whole = (b) => b.length >= 5 && b.length >= 5 + b.readUInt16BE(3);
  const refuse = (hello) => {
    if (fault === 'drops-large') return hello.length > 1000;
    if (fault === 'late') return hello.length > 1000 && large++ < 2;
    if (fault === 'late-1024') return hello.includes(Buffer.from([0x11, 0xed, 0x06, 0x81])) && large++ < 2;
    if (fault !== 'lossy') return false;
    if (hello.length > 1000) return large++ % 2 === 0;
    const id = hello.toString('latin1');
    return !seen.has(id) && Boolean(seen.add(id));
  };
  const ALERT = (code) => Buffer.from([0x15, 3, 3, 0, 2, 2, code]);
  const damage = (record) => {
    // Without a certificate for the name, only the request for another key share still goes out.
    if (fault === 'no-name' && !record.subarray(11, 15).equals(Buffer.from([0xcf, 0x21, 0xad, 0x74]))) return ALERT(80);
    if (record[0] !== 0x16 || record[5] !== 2) return record;
    if (fault === 'bad-kem' && record.readUInt16BE(3) > 1000) record[500] ^= 1;
    if (fault === 'no-marker' && record.subarray(35, 42).toString() === 'DOWNGRD') record.fill(7, 35, 43);
    const at = fault === 'reuse' ? record.indexOf(Buffer.from([3, 0, 0x1d, 32])) : -1;
    if (at > 0) record.fill(9, at + 4, at + 36);
    return record;
  };
  const server = net.createServer((client) => {
    let hello = Buffer.alloc(0), upstream = null, reply = Buffer.alloc(0), relaying = false;
    client.on('error', () => {});
    client.on('close', () => upstream?.destroy());
    client.on('data', (chunk) => {
      if (upstream) return void upstream.write(chunk);
      hello = Buffer.concat([hello, chunk]);
      if (!whole(hello)) return void (fault === 'reads-once' && client.destroy());
      if (refuse(hello)) return void client.destroy();
      if (fault === 'not-http' && hello.includes('http/1.1')) return void client.end(ALERT(120));
      upstream = net.connect(port, '127.0.0.1');
      upstream.on('error', () => client.destroy());
      upstream.on('close', () => client.end());
      upstream.on('data', (data) => {
        if (relaying) return void client.write(data);
        reply = Buffer.concat([reply, data]);
        if (!whole(reply)) return;
        relaying = true;
        // The first record or two: TLS 1.2 sends ServerHello and ServerKeyExchange together.
        client.write(damage(reply));
      });
      upstream.write(hello);
    });
  });
  track(server);
  return { port: await listen(server), close: () => shut(server) };
}

/** QUIC server that answers any Initial packet with a HelloRetryRequest for `group`. mode: null, 'retry', 'refuse' or 'silent'. */
export async function quicServer(port, group, mode = null) {
  const sock = dgram.createSocket('udp4'), scid = random(8);
  sock.on('message', async (msg, peer) => {
    if (mode === 'silent' || msg.length < 1200) return;
    const dcid = new Uint8Array(msg.subarray(6, 6 + msg[5])), at = 6 + msg[5], client = new Uint8Array(msg.subarray(at + 1, at + 1 + msg[at]));
    const token = msg[at + 1 + msg[at]];
    if (mode === 'retry' && !token) return sock.send(concat(Uint8Array.of(0xf0), u32(1), vec(client, 1), vec(scid, 1), ascii('token'), random(16)), peer.port, peer.address);
    const exts = concat(u16(43), u16(2), u16(0x0304), u16(51), u16(2), u16(group));
    const body = concat(u16(0x0303), Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex'), Uint8Array.of(0, 0x13, 1, 0), vec(exts, 2));
    const crypt = concat(Uint8Array.of(2), vec(body, 3)), ack = Uint8Array.of(2, 0, 0, 0, 0);
    const frames = mode === 'refuse' ? concat(ack, Uint8Array.of(0x1c, 0x41, 0x28, 0, 0))
      : concat(ack, Uint8Array.of(6, 20, crypt.length - 20), crypt.subarray(20), Uint8Array.of(6, 0, 20), crypt.subarray(0, 20));   // out of order
    const head = concat(Uint8Array.of(0xc1), u32(1), vec(client, 1), vec(scid, 1), Uint8Array.of(0), u16(0x4000 | (2 + frames.length + 16)), u16(7));
    const keys = await initialKeys(dcid, 'server'), packet = concat(head, await keys.aead('encrypt', 7, head, frames));
    const mask = await keys.mask(packet.subarray(head.length + 2, head.length + 18));
    packet[0] ^= mask[0] & 0x0f; packet[head.length - 2] ^= mask[1]; packet[head.length - 1] ^= mask[2];
    sock.send(packet, peer.port, peer.address);
  });
  await new Promise((resolve, reject) => { sock.on('error', reject); sock.bind(port, '127.0.0.1', resolve); });
  return { port: sock.address().port, close: () => new Promise((r) => sock.close(r)) };
}

/**
 * Minimal IKEv2 responder with a fixed policy, written independently of the
 * scanner's own parser so the two check each other.
 */
export async function ikeServer({ groups = [31, 14], addke = [], encr = [20], version = 0x20, ppk = false, guarded = false } = {}) {
  // guarded: treat half-open connections as strongSwan does (from the third on ask for a cookie, from the fifth on say nothing).
  const count = { halfOpen: 0, cookies: 0 };
  const sock = dgram.createSocket('udp4');
  const payloads = (first, buf) => {
    const out = [];
    for (let type = first, pos = 0; type && pos + 4 <= buf.length;) {
      const len = buf.readUInt16BE(pos + 2);
      out.push([type, buf.subarray(pos + 4, pos + len)]);
      type = buf[pos]; pos += len;
    }
    return out;
  };
  const transforms = (buf) => {   // proposal body -> [[type, id, attrs]]
    const out = [];
    for (let pos = 8 + buf[6], n = 0; n < buf[7]; n++) {
      const len = buf.readUInt16BE(pos + 2);
      out.push([buf[pos + 4], buf.readUInt16BE(pos + 6), buf.subarray(pos + 8, pos + len)]);
      pos += len;
    }
    return out;
  };
  const build = (spi, chain) => {
    const body = Buffer.concat(chain.map(([, data], i) => { const h = Buffer.alloc(4); h[0] = chain[i + 1]?.[0] ?? 0; h.writeUInt16BE(4 + data.length, 2); return Buffer.concat([h, data]); }));
    const head = Buffer.alloc(28);
    spi.copy(head); Buffer.from('1122334455667788', 'hex').copy(head, 8);
    head[16] = chain[0]?.[0] ?? 0; head[17] = version; head[18] = 34; head[19] = 0x20;
    head.writeUInt32BE(28 + body.length, 24);
    return Buffer.concat([head, body]);
  };
  const notify = (type, data = Buffer.alloc(0)) => { const h = Buffer.alloc(4); h.writeUInt16BE(type, 2); return [41, Buffer.concat([h, data])]; };
  sock.on('message', (msg, peer) => {
    const spi = msg.subarray(0, 8);
    const send = (chain) => sock.send(build(spi, chain), peer.port, peer.address);
    if (version !== 0x20) return send([notify(5)]);
    const parts = payloads(msg[16], msg.subarray(28));
    if (guarded && count.halfOpen >= 5) return;
    const cookie = crypto.createHash('sha256').update(spi).update(parts.find(([t]) => t === 40)[1]).digest();
    if (guarded && count.halfOpen >= 3 && !(parts[0][0] === 41 && parts[0][1].subarray(4).equals(cookie))) { count.cookies++; return send([notify(16390, cookie)]); }
    const sa = parts.find(([t]) => t === 33)[1], ke = parts.find(([t]) => t === 34)[1];
    for (let pos = 0; pos < sa.length;) {
      const len = sa.readUInt16BE(pos + 2), list = transforms(sa.subarray(pos, pos + len));
      pos += len;
      const pick = (type, allowed) => list.find(([t, id]) => t === type && allowed.includes(id));
      const e = pick(1, encr), g = pick(4, groups), prf = list.find(([t]) => t === 2), integ = list.find(([t]) => t === 3);
      const offersAdd = list.filter(([t]) => t === 6), add = pick(6, addke);
      if (!e || !g || (offersAdd.length && !add)) continue;
      if (ke.readUInt16BE(0) !== g[1]) { const want = Buffer.alloc(2); want.writeUInt16BE(g[1]); return send([notify(17, want)]); }
      count.halfOpen++;
      const chosen = [e, prf, ...(integ && e[1] !== 20 ? [integ] : []), g, ...(add ? [add] : [])];
      const body = Buffer.concat(chosen.map(([t, id, attrs], i) => { const h = Buffer.alloc(8); h[0] = i === chosen.length - 1 ? 0 : 3; h.writeUInt16BE(8 + attrs.length, 2); h[4] = t; h.writeUInt16BE(id, 6); return Buffer.concat([h, attrs]); }));
      const prop = Buffer.alloc(8);
      prop.writeUInt16BE(8 + body.length, 2); prop[4] = 1; prop[5] = 1; prop[7] = chosen.length;
      const keOut = Buffer.concat([ke.subarray(0, 4), Buffer.alloc(32, 7)]);
      return send([[33, Buffer.concat([prop, body])], [34, keOut], [40, Buffer.alloc(32, 9)], notify(16430), notify(16438),
        ...(ppk ? [notify(16435)] : []), [43, Buffer.from('882fe56d6fd20dbc2251613b2ebe5beb', 'hex')]]);
    }
    return send([notify(14)]);
  });
  await new Promise((resolve) => sock.bind(0, '127.0.0.1', resolve));
  return { port: sock.address().port, count, close: () => new Promise((r) => sock.close(r)) };
}
