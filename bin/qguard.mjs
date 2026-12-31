#!/usr/bin/env node
// Command line scanner:  node bin/qguard.mjs example.com ssh://host ike://vpn-host
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { cbom } from '../public/cbom.js';
import * as net from '../src/net-node.js';
import { VERSION, denied, family, parseTarget, portAllowed, scan, targetKey } from '../src/scan.js';

const HELP = `qguard ${VERSION}: post-quantum readiness scanner for TLS, STARTTLS, SSH and IKEv2

usage: qguard [options] [target ...]
  target                host, host:port, or URL such as ssh://host, ike://host, smtp://host:587
  -f, --targets-file F  file with one target per line (# comments allowed)
  -o, --output F        write the JSON report here (the summary is printed either way)
      --cbom F          also write a cryptographic bill of materials here (CycloneDX 1.6 JSON)
      --previous SRC    path or URL of an earlier report; its targets are rescanned and kept
      --forget LIST     targets to drop from the report
      --only-new        reuse previous results; scan only targets named on the command line or missing
      --project-url U   GitLab project URL, used by the site for its "scan a site" link
      --ref NAME        branch the site's pipeline link should use (default: main)
  -j, --jobs N          targets scanned in parallel (default 4)
  -t, --timeout S       per-connection timeout in seconds (default 8)
      --max-targets N   (default 150)
      --max-adhoc N     at most N command-line targets per run (0 = unlimited)
      --cooldown M      do not rescan a command-line target scanned less than M minutes ago
      --protocols LIST  families that may be scanned: tls, starttls, ssh, ike (default tls,starttls)
      --denylist F      file of hosts never to scan (subdomains included)
      --any-port        allow ports outside each protocol's usual set
      --allow-private   allow loopback/private/internal addresses (off by default)
      --own-ca          the targets use a certificate authority of their own, so do not take a certificate
                        missing from the public logs for an intercepted connection
      --brief           one line per target, without reasons and fixes
      --ignore-errors   exit with 0 even when a target could not be scanned
      --contact URL     https URL added to the User-Agent so site operators can reach you
      --json            print the full JSON report to stdout

exit code: 0 when every target was scanned, 1 when at least one could not be, 2 when there was
nothing to scan or an option is wrong`;

const split = (text) => String(text ?? '').split(/[\s,;]+/).filter(Boolean);
const note = (text) => process.stderr.write(text + '\n');

async function readTargetsFile(path) {
  return (await readFile(path, 'utf8')).split('\n').flatMap((line) => split(line.split('#')[0]));
}
/** Load an earlier results.json from a path or URL; missing is not an error. */
async function loadPrevious(source) {
  if (!source) return [];
  try {
    const data = /^https?:\/\//.test(source)
      ? await (await fetch(source, { signal: AbortSignal.timeout(20000) })).json() : JSON.parse(await readFile(source, 'utf8'));
    return (data.results ?? []).filter((r) => r && typeof r === 'object' && r.target);
  } catch (err) {
    note(`note: no previous results loaded from ${source} (${err.message})`);
    return [];
  }
}
const ageMinutes = (result) => { const t = Date.parse(result?.scanned_at); return Number.isNaN(t) ? Infinity : (Date.now() - t) / 60000; };

function normalise(rawTargets, policy = null) {
  const out = [];
  for (const raw of rawTargets) {
    let target;
    try { target = parseTarget(raw); } catch (err) { note(`skipping ${err.message}`); if (policy) policy.refused++; continue; }
    const { proto, host, port } = target, key = targetKey(proto, host, port);
    if (policy) {
      if (denied(host, policy.denylist)) { note(`refused ${key}: on the deny list`); policy.refused++; continue; }
      if (!policy.protocols.includes(family(proto))) { note(`refused ${key}: ${family(proto)} scanning is not enabled; add --protocols ${[...new Set([...policy.protocols, family(proto)])].sort().join(',')}`); policy.refused++; continue; }
      if (!policy.anyPort && !portAllowed(proto, port)) { note(`refused ${key}: port ${port} is not a standard ${proto} port (see --any-port)`); policy.refused++; continue; }
    }
    if (!out.includes(key)) out.push(key);
  }
  return out;
}

function line(result) {
  if (result.status !== 'ok') return `${result.target.padEnd(34)} ERROR  ${result.error}`;
  const a = result.assessment;
  const extra = result.protocols ? 'tls=' + result.protocols.filter((p) => p.supported).map((p) => p.id.split(' ')[1]).join('/') : '';
  return `${result.target.padEnd(34)} ${a.grade.padEnd(2)}  ${a.answer.text.padEnd(28)} kex=${(a.default_group || '-').padEnd(24)} ${extra}`;
}

/** The lines under a result that needs attention: the reason, the problems found and the settings that fix it. */
function why({ assessment: a, certificate }) {
  if (!a) return [];
  let out = a.answer.value === 'yes' ? [] : [`Why: ${a.summary}`];
  out.push(...a.findings.filter((f) => ['bad', 'warn'].includes(f.severity)).map((f) => `- ${f.title}`));
  if (a.answer.value === 'unknown') {      // the other problems are those of whatever answered
    out = [out[0], `- ${a.findings[0].title}: certificate issued by "${certificate.interception.issuer}"`,
      'Try: scan from another network, or add --own-ca if the site is meant to use its own certificate authority.'];
  }
  if (a.advice) {
    out.push(`Fix: ${a.advice.text}`);
    for (const s of a.advice.settings) out.push(`  ${s.software}, ${s.where} (needs ${s.needs}):`, ...s.setting.split('\n').map((l) => `    ${l}`));
  }
  return out.map((l) => `    ${l}`);
}

async function main() {
  const { values: args, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      'targets-file': { type: 'string', short: 'f' }, output: { type: 'string', short: 'o' }, cbom: { type: 'string' }, previous: { type: 'string' },
      forget: { type: 'string', default: '' }, 'only-new': { type: 'boolean', default: false },
      'project-url': { type: 'string', default: process.env.CI_PROJECT_URL ?? '' }, ref: { type: 'string', default: process.env.CI_DEFAULT_BRANCH ?? 'main' },
      jobs: { type: 'string', short: 'j', default: '4' }, timeout: { type: 'string', short: 't', default: '8' },
      'max-targets': { type: 'string', default: '150' }, 'max-adhoc': { type: 'string', default: '0' }, cooldown: { type: 'string', default: '0' },
      protocols: { type: 'string', default: 'tls,starttls' }, denylist: { type: 'string' }, 'any-port': { type: 'boolean', default: false },
      'own-ca': { type: 'boolean', default: false }, brief: { type: 'boolean', default: false }, 'ignore-errors': { type: 'boolean', default: false },
      'allow-private': { type: 'boolean', default: false }, contact: { type: 'string', default: process.env.CI_PROJECT_URL ?? '' },
      json: { type: 'boolean', default: false }, help: { type: 'boolean', short: 'h', default: false },
    },
  });
  if (args.help) { console.log(HELP); return 0; }
  const number = (name) => { const n = Number(args[name]); if (!Number.isFinite(n) || n < 0) throw new Error(`--${name} needs a number`); return n; };

  let denylist = [];
  if (args.denylist) {
    try { denylist = (await readTargetsFile(args.denylist)).map((t) => parseTarget(t).host); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  }
  const protocols = split(args.protocols.toLowerCase());
  const unknown = protocols.filter((p) => !['tls', 'starttls', 'ssh', 'ike'].includes(p));
  if (unknown.length) throw new Error(`unknown protocol(s): ${unknown.sort().join(', ')}`);
  const policy = { denylist, anyPort: args['any-port'], protocols, refused: 0 };
  const options = { timeoutMs: number('timeout') * 1000, allowPrivate: args['allow-private'], ownCa: args['own-ca'] };
  if (/^https:\/\/[\w./~-]+$/.test(args.contact)) options.userAgent = `qguard/${VERSION} (TLS configuration check; +${args.contact})`;

  const adhoc = normalise(positionals.flatMap(split), policy);
  const maxAdhoc = number('max-adhoc'), cooldown = number('cooldown'), maxTargets = number('max-targets');
  if (maxAdhoc && adhoc.length > maxAdhoc) { note(`refused: ${adhoc.length} targets requested, limit is ${maxAdhoc} per run`); return 2; }
  const requested = normalise([...adhoc, ...(args['targets-file'] ? await readTargetsFile(args['targets-file']) : [])], policy);
  const forget = normalise(split(args.forget));
  let missed = policy.refused;

  const previous = new Map();
  for (const r of await loadPrevious(args.previous)) {
    let ok = false;
    try { ok = normalise([r.target], policy).includes(r.target); } catch { /* not a target */ }
    if (ok) previous.set(r.target, r);
  }
  const explicit = new Set();
  for (const target of adhoc) {
    if (cooldown && ageMinutes(previous.get(target)) < cooldown) note(`skipping ${target}: scanned less than ${cooldown} minutes ago`);
    else explicit.add(target);
  }
  let targets = [...requested, ...[...previous.keys()].filter((t) => !requested.includes(t))].filter((t) => !forget.includes(t));
  if (targets.length > maxTargets) {
    note(`too many targets (${targets.length}); keeping the first ${maxTargets}`);
    missed += targets.length - maxTargets;
    targets = targets.slice(0, maxTargets);
  }
  if (!targets.length) { note(`no targets to scan${requested.length || missed ? '' : '; try: qguard example.com'}`); return 2; }

  const toScan = targets.filter((t) => !(args['only-new'] && !explicit.has(t) && previous.get(t)?.status === 'ok'));
  const results = new Map(targets.filter((t) => !toScan.includes(t)).map((t) => [t, previous.get(t)]));
  const queue = [...toScan];
  await Promise.all(Array.from({ length: Math.max(1, number('jobs')) }, async () => {
    for (let target = queue.shift(); target; target = queue.shift()) {
      const result = await scan(net, target, options);
      if (result.status !== 'ok' || result.assessment.answer.value === 'unknown') missed++;
      if (result.refused) { note(`${result.target}: ${result.error}`); results.delete(result.target); continue; }
      results.set(result.target, result);
      if (!args.json) console.log([line(result), ...(args.brief ? [] : why(result))].join('\n'));
    }
  }));

  const report = {
    generated_at: new Date().toISOString().slice(0, 19) + '+00:00', scanner_version: VERSION,
    project_url: args['project-url'], ref: args.ref,
    results: [...results.keys()].sort().map((t) => results.get(t)),
  };
  for (const [path, make] of [[args.output, (r) => r], [args.cbom, (r) => cbom(r)]]) {
    if (!path) continue;
    await mkdir(dirname(resolve(path)), { recursive: true });
    await writeFile(path, JSON.stringify(make(report), null, 1));
    note(`wrote ${path} (${results.size} targets)`);
  }
  if (args.json) console.log(JSON.stringify(report, null, 1));
  return missed && !args['ignore-errors'] ? 1 : 0;
}

main().then((code) => { process.exitCode = code; }, (err) => { note(`qguard: ${err.message}`); process.exitCode = 2; });
