// HTTP API for instant scans: enter a host on the page, get the result back.
// Framework-free: handle() takes the request parts and returns { status, body }.
// Used by the Cloudflare Worker (src/worker.js), the Vercel function
// (api/scan.js) and the local server (bin/serve.mjs).
//
// Bot and abuse controls, in the order they are applied to a scan request:
//   1. same-origin only (Origin must match Host; scripts without Origin are refused)
//   2. target validation and protocol/port policy, deny list
//   3. per-visitor and global rate limits
//   4. proof of work: the browser must solve a signed, single-use, short-lived
//      puzzle (about a second of CPU) before each scan
//   5. CAPTCHA: the visitor types the characters from a generated image
//      (captcha.js), or passes Cloudflare Turnstile instead when
//      TURNSTILE_SECRET and TURNSTILE_SITE_KEY are set
//   6. the scanner's own rules: public addresses only, results cached 30 minutes,
//      people asking for the same site at the same time share one scan
//
// Settings (environment variables, or Worker vars/secrets):
//   SCAN_SECRET          signs puzzles; required wherever more than one instance runs
//   SCAN_DIFFICULTY      puzzle difficulty in bits (default 16)
//   PUBLIC_PROTOCOLS     tls,starttls,ssh,ike (default tls)
//   TURNSTILE_SECRET, TURNSTILE_SITE_KEY   optional human check
//   SCAN_ALLOW_PRIVATE=1 development only: allow loopback/private targets
//
// Rate limits, used puzzles and the cache live in memory, per running instance.

import * as captcha from './captcha.js';
import { ascii, hex, random } from './bytes.js';
import { denied, family, parseTarget, portAllowed, scan, targetKey } from './scan.js';

export const CHALLENGE_TTL = 600;        // seconds a puzzle and CAPTCHA image stay valid
export const CACHE_TTL = 30 * 60;        // seconds a result is reused
const RETRY_TTL = 60;                    // a failed or cut-short scan may be tried again sooner
const DEADLINE_MS = 35_000;              // no new connections after this; hosts stop a request at 60 seconds
const VISITOR_LIMIT = [5, 300];          // scans per visitor per window (seconds)
const GLOBAL_LIMIT = [40, 300];          // scans overall per window
export const MAX_BODY = 8192;

const used = new Map();     // challenge -> expiry
const hits = new Map();     // visitor -> timestamps
const cache = new Map();    // target -> [storedAt, result, seconds to keep it]
const running = new Map();  // target -> promise of its result
let fallbackSecret = null;

function config(env) {
  const bits = Number.parseInt(env.SCAN_DIFFICULTY ?? '16', 10);
  return {
    difficulty: Math.max(8, Math.min(26, Number.isFinite(bits) ? bits : 16)),
    protocols: String(env.PUBLIC_PROTOCOLS ?? 'tls').split(',').map((p) => p.trim()).filter(Boolean),
    turnstileSecret: env.TURNSTILE_SECRET ?? '', turnstileSitekey: env.TURNSTILE_SITE_KEY ?? '',
    allowPrivate: env.SCAN_ALLOW_PRIVATE === '1',
    secret: ascii(env.SCAN_SECRET || (fallbackSecret ??= hex(random(32)))),
  };
}

export const parseDenylist = (text) => String(text ?? '').split('\n').map((l) => l.split('#')[0].trim().toLowerCase()).filter(Boolean);

export async function newChallenge(secret, now = Date.now() / 1000) {
  const stamp = `${Math.floor(now)}.${hex(random(8))}`;
  return `${stamp}.${await captcha.hmacHex(secret, stamp)}`;
}

export function leadingZeroBits(digest) {
  let bits = 0;
  for (const byte of digest) {
    if (byte === 0) { bits += 8; continue; }
    return bits + Math.clz32(byte) - 24;
  }
  return bits;
}

/** null when the puzzle is valid, fresh, unused and solved; else a reason. */
export async function checkWork(secret, challenge, nonce, difficulty, now = Date.now() / 1000) {
  if (typeof challenge !== 'string' || typeof nonce !== 'string' || challenge.length > 100 || nonce.length > 32) return 'Missing verification.';
  const parts = challenge.split('.');
  if (parts.length !== 3 || !/^\d+$/.test(parts[0])) return 'Invalid verification.';
  if (!captcha.sameText(await captcha.hmacHex(secret, `${parts[0]}.${parts[1]}`), parts[2])) return 'Invalid verification.';
  const age = now - Number(parts[0]);
  if (!(age >= -5 && age <= CHALLENGE_TTL)) return 'Verification expired. Try again.';
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${challenge}:${nonce}`)));
  if (leadingZeroBits(digest) < difficulty) return 'Verification failed.';
  for (const [key, expiry] of used) if (expiry < now) used.delete(key);
  if (used.has(challenge)) return 'Verification already used. Try again.';
  used.set(challenge, now + CHALLENGE_TTL + 5);
  return null;
}

function overLimit(key, [count, window], now) {
  const list = (hits.get(key) ?? []).filter((t) => t >= now - window);
  if (list.length >= count) { hits.set(key, list); return true; }
  list.push(now);
  hits.set(key, list);
  if (hits.size > 5000) for (const [k, v] of hits) if (!v.length || v.at(-1) < now - window) hits.delete(k);   // bound memory
  return false;
}

/** Who a limit counts: one IPv4 address, or a whole IPv6 network (/64), since every home and server has one of those. */
export function visitor(ip) {
  const text = String(ip).toLowerCase().split('%')[0], v4 = /(?:^|:)(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (v4) return v4[1];
  if (!text.includes(':')) return text;
  const [head, tail] = text.split('::').map((part) => part.split(':').filter(Boolean));
  const groups = tail ? [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail] : head;
  return groups.slice(0, 4).map((g) => Number.parseInt(g, 16).toString(16)).join(':');
}

async function turnstileOk(secret, token, ip) {
  try {
    const resp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST', body: new URLSearchParams({ secret, response: token, remoteip: ip }), signal: AbortSignal.timeout(8000),
    });
    return Boolean((await resp.json()).success);
  } catch { return false; }
}

function sameOrigin(headers) {
  const { origin, host } = headers;
  if (!origin || !host) return false;
  try { return new URL(origin).host.toLowerCase() === host.toLowerCase(); } catch { return false; }
}

/** Forget cached results and counters (tests). */
export function reset() { used.clear(); hits.clear(); cache.clear(); running.clear(); }

/**
 * method, headers (lower-case keys), body (string), clientIp, env (settings),
 * net (network adapter), denylist (array of hosts). Returns { status, body }.
 */
export async function handle({ method, headers = {}, body = '', clientIp = 'unknown', env = {}, net, denylist = [], scanner = scan }) {
  const cfg = config(env);
  const reply = (status, data) => ({ status, body: data });
  if (method === 'GET') {
    // Page asks: is instant scanning available, and what must I solve?
    const info = { instant: true, challenge: await newChallenge(cfg.secret), difficulty: cfg.difficulty, protocols: cfg.protocols,
      cache_minutes: CACHE_TTL / 60, valid_seconds: CHALLENGE_TTL, turnstile_sitekey: '', captcha_id: '', captcha_image: '' };
    if (cfg.turnstileSecret && cfg.turnstileSitekey) info.turnstile_sitekey = cfg.turnstileSitekey;
    else [info.captcha_id, info.captcha_image] = await captcha.create(cfg.secret, info.challenge);
    return reply(200, info);
  }
  if (method !== 'POST') return reply(405, { error: 'Method not allowed.' });
  if (!sameOrigin(headers)) return reply(403, { error: 'Forbidden.' });
  let data, target;
  try {
    if (body.length > MAX_BODY) throw new Error('too large');
    data = JSON.parse(body);
    if (typeof data?.target !== 'string' || data.target.length > 300) throw new Error('bad target');
    target = parseTarget(data.target);
  } catch { return reply(400, { error: 'Enter a host name such as example.com.' }); }

  const { proto, host, port } = target;
  const key = targetKey(proto, host, port);
  if (!cfg.protocols.includes(family(proto))) return reply(400, { error: `${family(proto).toUpperCase()} scanning is not enabled here.` });
  if (proto === 'ike' && !net.supportsUdp) return reply(400, { error: 'IKE scanning is not available on this hosting platform.' });
  if (!portAllowed(proto, port)) return reply(400, { error: `Port ${port} is not a standard port for this protocol.` });
  if (denied(host, denylist)) return reply(403, { error: 'This host has asked not to be scanned.' });

  const now = Date.now() / 1000;
  const cached = cache.get(key);
  if (cached && now - cached[0] < cached[2]) return reply(200, { result: cached[1], cached: true });

  if (overLimit(`ip:${visitor(clientIp)}`, VISITOR_LIMIT, now)) return reply(429, { error: 'Too many scans from your address. Try again in a few minutes.' });
  let problem = await checkWork(cfg.secret, data.challenge, data.nonce, cfg.difficulty, now);
  if (problem) return reply(403, { error: problem });
  if (cfg.turnstileSecret && cfg.turnstileSitekey) {
    if (!(await turnstileOk(cfg.turnstileSecret, String(data.token ?? '').slice(0, 2048), clientIp))) {
      return reply(403, { error: 'Human verification failed. Reload the page and try again.' });
    }
  } else {
    // One guess per image: it is tied to the puzzle issued with it, which is now spent.
    problem = await captcha.verify(cfg.secret, data.captcha_id, data.captcha, data.challenge, CHALLENGE_TTL, now);
    if (problem) return reply(403, { error: problem, captcha_failed: true });
  }
  let job = running.get(key);
  if (!job) {
    if (overLimit('all', GLOBAL_LIMIT, now)) return reply(429, { error: 'The scanner is busy. Try again in a few minutes.' });
    job = scanner(net, key, { timeoutMs: 6000, deadlineMs: DEADLINE_MS, allowPrivate: cfg.allowPrivate }).finally(() => running.delete(key));
    running.set(key, job);
  }
  const result = await job;
  if (result.refused) return reply(400, { error: 'That host does not resolve to a public address.' });
  cache.set(key, [now, result, result.status === 'ok' && !result.truncated ? CACHE_TTL : RETRY_TTL]);
  for (const [k, v] of cache) if (now - v[0] > v[2]) cache.delete(k);
  return reply(200, { result, cached: false });
}
