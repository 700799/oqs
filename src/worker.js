// Cloudflare Worker entry point. Static files in public/ are served by the
// Workers assets layer (see wrangler.toml); this script answers /api/scan.
import * as net from './net-cloudflare.js';
import { MAX_BODY, handle, parseDenylist } from './webapi.js';
import denylistText from '../denylist.txt';

const denylist = parseDenylist(denylistText);
const json = (status, body) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== '/api/scan') return new Response('Not found', { status: 404 });
    // Each Worker instance would otherwise invent its own key and reject puzzles issued by another.
    if (!env.SCAN_SECRET) return json(503, { error: 'Scanning is not configured: set the SCAN_SECRET secret (wrangler secret put SCAN_SECRET).' });
    try {
      const body = request.method === 'POST' ? (await request.text()).slice(0, MAX_BODY + 1) : '';
      const out = await handle({
        method: request.method, body, env, net, denylist,
        headers: { origin: request.headers.get('origin'), host: url.host },
        clientIp: request.headers.get('cf-connecting-ip') || 'unknown',
      });
      return json(out.status, out.body);
    } catch {
      return json(500, { error: 'The scan failed unexpectedly.' });
    }
  },
};
