// Network adapter for Node: TCP via node:net, UDP via node:dgram, system DNS.
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';

export const name = 'node';
export const supportsUdp = true;
export const maxConnections = Infinity;
export const maxParallel = 4;

export function connect(address, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: address, port });
    const chunks = [];
    let waiter = null, ended = false, failure = null;
    const wake = () => { if (waiter) { const w = waiter; waiter = null; w(); } };
    const timer = setTimeout(() => { socket.destroy(); reject(new Error('timeout')); }, timeoutMs);
    socket.on('data', (d) => { chunks.push(new Uint8Array(d.buffer, d.byteOffset, d.length).slice()); wake(); });
    socket.on('end', () => { ended = true; wake(); });
    socket.on('close', () => { ended = true; wake(); });
    socket.on('error', (err) => { failure = err; ended = true; clearTimeout(timer); reject(err); wake(); });
    socket.on('connect', () => {
      clearTimeout(timer);
      resolve({
        async read() {
          for (;;) {
            if (chunks.length) return chunks.shift();
            if (failure) throw failure;
            if (ended) return null;
            await new Promise((r) => { waiter = r; });
          }
        },
        write: (data) => new Promise((res, rej) => socket.write(data, (err) => (err ? rej(err) : res()))),
        close: () => socket.destroy(),
      });
    });
  });
}

/**
 * One UDP request/response. Resolves with the datagram, or null on timeout.
 * accept(data) may return a new packet instead of true/false: it is then sent
 * from the same socket and the wait goes on (QUIC address validation).
 */
export function udpExchange(address, port, packet, timeoutMs, accept) {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket(address.includes(':') ? 'udp6' : 'udp4');
    let done = false, queue = Promise.resolve();
    const finish = (fn, value) => { if (done) return; done = true; clearTimeout(timer); try { sock.close(); } catch { /* closed */ } fn(value); };
    const timer = setTimeout(() => finish(resolve, null), timeoutMs);
    const send = (data) => { if (!done) sock.send(data, (err) => { if (err) finish(reject, err); }); };
    sock.on('error', (err) => finish(reject, err));
    sock.on('message', (msg) => {
      const data = new Uint8Array(msg.buffer, msg.byteOffset, msg.length).slice();
      queue = queue.then(async () => {
        const verdict = accept ? await accept(data) : true;
        if (verdict instanceof Uint8Array) send(verdict);
        else if (verdict) finish(resolve, data);
      }).catch((err) => finish(reject, err));
    });
    sock.connect(port, address, () => send(packet));
  });
}

export async function resolve(host) {
  if (net.isIP(host)) return [host];
  const found = await dns.lookup(host, { all: true });
  return [...new Set(found.sort((a, b) => a.family - b.family).map((a) => a.address))];
}

/**
 * One HEAD request over the platform's own TLS stack. Also reports whether
 * Node's certificate store trusts the chain.
 */
export function httpHead(address, port, host, userAgent, timeoutMs, web = true) {
  return new Promise((resolve) => {
    const isIp = net.isIP(host) !== 0;
    const socket = tls.connect({ host: address, port, servername: isIp ? undefined : host, rejectUnauthorized: false, ...(web && { ALPNProtocols: ['http/1.1'] }) });
    let data = '', trust = null;
    const finish = () => {
      clearTimeout(timer);
      socket.destroy();
      const lines = data.split('\r\n\r\n')[0].split('\r\n');
      if (!lines[0].startsWith('HTTP/')) return resolve(trust ? { status: null, headers: {}, trust } : null);
      const headers = {};
      for (const line of lines.slice(1)) {
        const at = line.indexOf(':');
        if (at > 0) headers[line.slice(0, at).trim().toLowerCase()] ??= line.slice(at + 1).trim();
      }
      const code = lines[0].split(' ')[1];
      resolve({ status: /^\d+$/.test(code ?? '') ? Number(code) : null, headers, trust });
    };
    const timer = setTimeout(finish, timeoutMs);
    socket.setEncoding('latin1');
    socket.on('secureConnect', () => {
      trust = { authorized: socket.authorized, error: socket.authorized ? null : String(socket.authorizationError || 'validation failed') };
      if (!web) return finish();
      socket.write(`HEAD / HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: ${userAgent}\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
    });
    socket.on('data', (chunk) => { data += chunk; if (data.includes('\r\n\r\n') || data.length > 65536) finish(); });
    socket.on('error', (err) => {
      // It does not speak HTTP (a mail server, for example), but its certificate can still be judged.
      if (!web || !/NO_APPLICATION_PROTOCOL/.test(err.code)) return finish();
      clearTimeout(timer);
      resolve(httpHead(address, port, host, userAgent, timeoutMs, false));
    });
    socket.on('close', finish);
  });
}
