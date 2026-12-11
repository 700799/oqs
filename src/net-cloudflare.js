// Network adapter for Cloudflare Workers: TCP through the Sockets API
// (cloudflare:sockets), DNS over HTTPS. Workers cannot send UDP, so IKEv2
// is not available here, and Cloudflare caps outbound connections per request.
import { connect as open } from 'cloudflare:sockets';

export const name = 'cloudflare';
export const supportsUdp = false;
export const maxConnections = 40;   // free plan allows 50 subrequests per request; keep headroom for DNS
export const maxParallel = 4;       // six simultaneous connections are allowed

export async function connect(address, port, timeoutMs) {
  const socket = open({ hostname: address, port }, { secureTransport: 'off', allowHalfOpen: false });
  let timer;
  try {
    await Promise.race([socket.opened, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timeout')), timeoutMs); })]);
  } catch (err) {
    try { await socket.close(); } catch { /* never opened */ }
    throw new Error(/cannot connect to the specified address|proxy request failed/i.test(err.message)
      ? 'this address cannot be reached from the hosting platform (Cloudflare Workers cannot open raw connections to sites behind Cloudflare itself)'
      : err.message || 'connection failed');
  } finally { clearTimeout(timer); }
  const reader = socket.readable.getReader(), writer = socket.writable.getWriter();
  return {
    async read() { const { value, done } = await reader.read(); return done ? null : value; },
    write: (data) => writer.write(data),
    close() { socket.close().catch(() => {}); },
  };
}

export function udpExchange() {
  throw new Error('UDP is not available on this platform');
}

async function doh(host, type) {
  const resp = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`, { headers: { accept: 'application/dns-json' } });
  if (!resp.ok) throw new Error(`resolver answered ${resp.status}`);
  const wanted = type === 'A' ? 1 : 28;
  return ((await resp.json()).Answer ?? []).filter((a) => a.type === wanted).map((a) => a.data);
}
export async function resolve(host) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':')) return [host];
  const v4 = await doh(host, 'A');
  if (v4.length) return v4;
  const v6 = await doh(host, 'AAAA');   // only when there is no IPv4 address
  if (!v6.length) throw new Error('host not found');
  return v6;
}

/** One HEAD request with the platform's fetch. Redirects are not followed. */
export async function httpHead(address, port, host, userAgent, timeoutMs) {
  const name = host.includes(':') ? `[${host}]` : host;
  const resp = await fetch(`https://${name}${port === 443 ? '' : ':' + port}/`, {
    method: 'HEAD', redirect: 'manual', headers: { 'user-agent': userAgent, accept: '*/*' }, signal: AbortSignal.timeout(timeoutMs),
  });
  return { status: resp.status, headers: Object.fromEntries(resp.headers), trust: null };
}
