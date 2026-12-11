// Test fixtures: a self-signed certificate and small loopback servers.
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import net from 'node:net';
import tls from 'node:tls';

const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  const len = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 255];
  return Buffer.concat([Buffer.from([tag, ...len]), body]);
};
const oid = (hex) => der(0x06, Buffer.from(hex, 'hex'));
const utc = (date) => der(0x17, Buffer.from(date.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));

/** Self-signed ECDSA P-256 certificate for `name`; returns PEM key and cert. */
export function makeCert(name = 'localhost', { days = 30 } = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const algorithm = der(0x30, oid('2a8648ce3d040302'));                              // ecdsa-with-SHA256
  const subject = der(0x30, der(0x31, der(0x30, oid('550403'), der(0x0c, Buffer.from(name)))));
  const now = Date.now();
  const san = der(0x30, oid('551d11'), der(0x04, der(0x30, der(0x82, Buffer.from(name)))));
  const tbs = der(0x30, der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.concat([Buffer.from([1]), crypto.randomBytes(8)])),
    algorithm, subject, der(0x30, utc(new Date(now - 86400e3)), utc(new Date(now + days * 86400e3))), subject,
    publicKey.export({ type: 'spki', format: 'der' }), der(0xa3, der(0x30, san)));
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
const HTTP_REPLY = 'HTTP/1.1 200 OK\r\nServer: nginx/1.27\r\nAlt-Svc: h3=":443"; ma=86400\r\nStrict-Transport-Security: max-age=600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n';

/** TLS server answering every request with a canned HTTP reply. smtp: true (STARTTLS) or 'plain' (not offered). */
export async function tlsServer(pem, options = {}, smtp = false) {
  const settings = { ...pem, ...options };
  const onSecure = (socket) => { socket.on('error', () => {}); socket.on('data', () => socket.end(HTTP_REPLY)); };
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
/** SSH server that sends a banner and a KEXINIT, nothing more. */
export async function sshServer(banner, { kex = [], hostKeys = ['ssh-ed25519'], ciphers = ['aes256-gcm@openssh.com'], macs = ['hmac-sha2-256'] } = {}) {
  const payload = Buffer.concat([Buffer.from([20]), Buffer.alloc(16),
    ...[kex, hostKeys, ciphers, ciphers, macs, macs, ['none'], ['none'], [], []].map(nameList), Buffer.alloc(5)]);
  const pad = 8 - ((payload.length + 5) % 8) + 4;
  const head = Buffer.alloc(5);
  head.writeUInt32BE(payload.length + pad + 1);
  head[4] = pad;
  const reply = Buffer.concat([Buffer.from(`Welcome\r\n${banner}\r\n`), head, payload, Buffer.alloc(pad)]);
  const server = net.createServer((socket) => { socket.on('error', () => {}); socket.write(reply); });
  track(server);
  return { port: await listen(server), close: () => shut(server) };
}

/**
 * Minimal IKEv2 responder with a fixed policy, written independently of the
 * scanner's own parser so the two check each other.
 */
export async function ikeServer({ groups = [31, 14], addke = [], encr = [20], version = 0x20, ppk = false } = {}) {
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
    const sa = parts.find(([t]) => t === 33)[1], ke = parts.find(([t]) => t === 34)[1];
    for (let pos = 0; pos < sa.length;) {
      const len = sa.readUInt16BE(pos + 2), list = transforms(sa.subarray(pos, pos + len));
      pos += len;
      const pick = (type, allowed) => list.find(([t, id]) => t === type && allowed.includes(id));
      const e = pick(1, encr), g = pick(4, groups), prf = list.find(([t]) => t === 2), integ = list.find(([t]) => t === 3);
      const offersAdd = list.filter(([t]) => t === 6), add = pick(6, addke);
      if (!e || !g || (offersAdd.length && !add)) continue;
      if (ke.readUInt16BE(0) !== g[1]) { const want = Buffer.alloc(2); want.writeUInt16BE(g[1]); return send([notify(17, want)]); }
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
  return { port: sock.address().port, close: () => new Promise((r) => sock.close(r)) };
}
