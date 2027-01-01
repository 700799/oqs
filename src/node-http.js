// Shared by the Node entry points (bin/serve.mjs and the Vercel function):
// adapt a node:http request to webapi.handle().
import { readFileSync } from 'node:fs';
import * as net from './net-node.js';
import { MAX_BODY, handle, parseDenylist } from './webapi.js';

let denylist = [];
try { denylist = parseDenylist(readFileSync(new URL('../denylist.txt', import.meta.url), 'utf8')); } catch { /* no deny list */ }

function readBody(req) {
  return new Promise((resolve) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { if (body.length <= MAX_BODY) body += chunk; });
    req.on('end', () => resolve(body));
    req.on('error', () => resolve(''));
  });
}

/** trustProxy: take the visitor address from x-real-ip / x-forwarded-for (only behind a proxy that sets them). */
export async function apiScan(req, res, { trustProxy = false, needSecret = false } = {}) {
  let out;
  try {
    // Each instance would otherwise invent its own key and reject puzzles issued by another.
    if (needSecret && !process.env.SCAN_SECRET) throw Object.assign(new Error(), { status: 503, text: 'Scanning is not configured: set the SCAN_SECRET environment variable.' });
    const forwarded = trustProxy ? String(req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim() : '';
    out = await handle({
      method: req.method, body: req.method === 'POST' ? await readBody(req) : '', env: process.env, net, denylist,
      headers: { origin: req.headers.origin, host: req.headers.host },
      clientIp: forwarded || req.socket.remoteAddress || 'unknown',
    });
  } catch (err) {
    out = { status: err.status ?? 500, body: { error: err.text ?? 'The scan failed unexpectedly.' } };
  }
  const data = JSON.stringify(out.body);
  res.writeHead(out.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Length': Buffer.byteLength(data) });
  res.end(data);
}
