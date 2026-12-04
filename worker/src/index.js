/* PQ Scan gateway: the only public way to start a scan.

   Browser -> this Worker -> GitLab pipeline trigger -> scanner -> Pages.

   The GitLab trigger token never leaves the Worker. A request is forwarded
   only if it (1) comes from the Pages site's origin, (2) carries a valid
   Cloudflare Turnstile token, (3) is within the per-visitor and global rate
   limits, and (4) names a syntactically valid target for an allowed protocol.
   The scanner then applies its own checks (public address, standard port,
   deny list, cooldown).

   Secrets: TURNSTILE_SECRET, GITLAB_TRIGGER_TOKEN
   Vars:    ALLOWED_ORIGIN, GITLAB_PROJECT_ID, GITLAB_REF (main),
            GITLAB_URL (https://gitlab.com), PUBLIC_PROTOCOLS (tls)
   Bindings (optional): VISITOR_LIMIT, GLOBAL_LIMIT rate limiters */

const SCHEMES = {
  https: ["tls", 443], http: ["tls", 443], tls: ["tls", 443], ssl: ["tls", 443],
  smtps: ["tls", 465], imaps: ["tls", 993], pop3s: ["tls", 995], ldaps: ["tls", 636], ftps: ["tls", 990],
  ssh: ["ssh", 22], sftp: ["ssh", 22], ike: ["ike", 500], ikev2: ["ike", 500], ipsec: ["ike", 500],
  smtp: ["smtp", 25], submission: ["smtp", 587], imap: ["imap", 143], pop3: ["pop3", 110],
  ftp: ["ftp", 21], ldap: ["ldap", 389],
};
const FAMILY = { tls: "tls", ssh: "ssh", ike: "ike", smtp: "starttls", imap: "starttls", pop3: "starttls", ftp: "starttls", ldap: "starttls" };
const DEFAULT_PORT = { tls: 443, ssh: 22, ike: 500, smtp: 25, imap: 143, pop3: 110, ftp: 21, ldap: 389 };
const TARGET_RE = /^(?:([a-z][a-z0-9+.-]*):\/\/)?([^\/:?#\s\[\]@]+)(?::(\d{1,5}))?$/i;
const HOST_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;

/* Returns the canonical target string, or null. Stricter than the scanner:
   real DNS names only (no IP literals, no single-label names), no paths. */
export function parseTarget(text, protocols) {
  if (typeof text !== "string" || text.length > 300) return null;
  const m = TARGET_RE.exec(text.trim());
  if (!m) return null;
  const scheme = SCHEMES[(m[1] || "tls").toLowerCase()];
  if (!scheme || !protocols.includes(FAMILY[scheme[0]])) return null;
  const host = m[2].toLowerCase().replace(/\.$/, "");
  if (!HOST_RE.test(host)) return null;
  const port = m[3] ? Number(m[3]) : scheme[1];
  if (port < 1 || port > 65535) return null;
  const name = port === DEFAULT_PORT[scheme[0]] ? host : `${host}:${port}`;
  return scheme[0] === "tls" ? name : `${scheme[0]}://${name}`;
}

function reply(status, body, origin) {
  const headers = { "content-type": "application/json", "cache-control": "no-store", vary: "Origin" };
  if (origin) {
    headers["access-control-allow-origin"] = origin;
    headers["access-control-allow-methods"] = "POST, OPTIONS";
    headers["access-control-allow-headers"] = "content-type";
    headers["access-control-max-age"] = "600";
  }
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers });
}

async function limited(binding, key) {
  if (!binding) return false;
  const { success } = await binding.limit({ key });
  return !success;
}

export default {
  async fetch(request, env) {
    const allowed = (env.ALLOWED_ORIGIN || "").replace(/\/$/, "");
    const origin = request.headers.get("origin");
    // Browsers always send Origin on cross-site POSTs; anything else is not our page.
    if (!allowed || origin !== allowed) return reply(403, { error: "forbidden" });
    if (request.method === "OPTIONS") return reply(204, null, allowed);
    if (request.method !== "POST" || new URL(request.url).pathname !== "/scan") {
      return reply(404, { error: "not found" }, allowed);
    }

    let body;
    try {
      const raw = await request.text();
      if (raw.length > 4096) throw new Error("too large");
      body = JSON.parse(raw);
    } catch {
      return reply(400, { error: "Bad request." }, allowed);
    }

    const protocols = (env.PUBLIC_PROTOCOLS || "tls").split(",").map((s) => s.trim()).filter(Boolean);
    const target = parseTarget(body && body.target, protocols);
    if (!target) return reply(400, { error: "That is not a host this scanner accepts." }, allowed);

    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    if (await limited(env.VISITOR_LIMIT, ip)) {
      return reply(429, { error: "Too many scans from your address. Try again in a minute." }, allowed);
    }

    // Turnstile: tokens are single-use and expire after five minutes.
    if (typeof body.token !== "string" || !body.token || body.token.length > 2048) {
      return reply(400, { error: "Complete the verification first." }, allowed);
    }
    const form = new FormData();
    form.append("secret", env.TURNSTILE_SECRET);
    form.append("response", body.token);
    form.append("remoteip", ip);
    let verdict;
    try {
      const check = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: form });
      verdict = await check.json();
    } catch {
      return reply(502, { error: "Verification service unavailable. Try again." }, allowed);
    }
    if (!verdict.success) return reply(403, { error: "Verification failed. Reload the page and try again." }, allowed);

    // Counted only after a human check passed, so bots cannot exhaust it.
    if (await limited(env.GLOBAL_LIMIT, "all")) {
      return reply(429, { error: "The scanner is busy. Try again in a minute." }, allowed);
    }

    const api = `${(env.GITLAB_URL || "https://gitlab.com").replace(/\/$/, "")}/api/v4/projects/` +
      `${encodeURIComponent(env.GITLAB_PROJECT_ID)}/trigger/pipeline`;
    const params = new URLSearchParams();
    params.set("token", env.GITLAB_TRIGGER_TOKEN);
    params.set("ref", env.GITLAB_REF || "main");
    params.set("variables[TARGETS]", target);
    let started;
    try {
      started = await fetch(api, { method: "POST", body: params });
    } catch {
      return reply(502, { error: "Could not reach the scanner. Try again." }, allowed);
    }
    if (!started.ok) {
      console.log("gitlab trigger failed", started.status);
      return reply(502, { error: "The scanner did not accept the job. Try again later." }, allowed);
    }
    return reply(202, { target, queued_at: new Date().toISOString() }, allowed);
  },
};
