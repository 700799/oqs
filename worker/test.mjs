// node --test worker/test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import worker, { parseTarget } from "./src/index.js";

const ORIGIN = "https://team.gitlab.io";
const env = (extra = {}) => ({
  ALLOWED_ORIGIN: ORIGIN, GITLAB_PROJECT_ID: "group/pq scan", TURNSTILE_SECRET: "ts-secret",
  GITLAB_TRIGGER_TOKEN: "glptt-secret", ...extra,
});
const post = (body, headers = {}) => new Request("https://gw.example/scan", {
  method: "POST", headers: { origin: ORIGIN, "cf-connecting-ip": "203.0.113.9", ...headers },
  body: typeof body === "string" ? body : JSON.stringify(body),
});

function mockFetch({ human = true, gitlab = 201 } = {}) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    if (String(url).includes("siteverify")) return Response.json({ success: human });
    return new Response("{}", { status: gitlab });
  };
  return calls;
}

test("parseTarget", () => {
  assert.equal(parseTarget("https://Example.com", ["tls"]), "example.com");
  assert.equal(parseTarget("example.com:8443", ["tls"]), "example.com:8443");
  assert.equal(parseTarget("ssh://host.example.com", ["tls", "ssh"]), "ssh://host.example.com");
  assert.equal(parseTarget("ssh://host.example.com", ["tls"]), null);
  for (const bad of ["", "localhost", "10.0.0.1", "169.254.169.254", "[::1]", "a b.com", "x.com/path",
    "x.com;id", "user@x.com", "$(id).com", "x.com:99999", "gopher://x.com", 42, null, "a".repeat(400) + ".com"]) {
    assert.equal(parseTarget(bad, ["tls", "ssh", "ike", "starttls"]), null, String(bad));
  }
});

test("happy path triggers one pipeline with only TARGETS", async () => {
  const calls = mockFetch();
  const res = await worker.fetch(post({ target: "Example.com", token: "tok" }), env());
  assert.equal(res.status, 202);
  assert.equal((await res.json()).target, "example.com");
  assert.equal(res.headers.get("access-control-allow-origin"), ORIGIN);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].init.body.get("secret"), "ts-secret");
  assert.equal(calls[0].init.body.get("remoteip"), "203.0.113.9");
  assert.equal(calls[1].url, "https://gitlab.com/api/v4/projects/group%2Fpq%20scan/trigger/pipeline");
  assert.deepEqual([...calls[1].init.body.keys()], ["token", "ref", "variables[TARGETS]"]);
  assert.equal(calls[1].init.body.get("variables[TARGETS]"), "example.com");
});

test("rejections never reach GitLab", async () => {
  const cases = [
    [post({ target: "example.com", token: "t" }, { origin: "https://evil.example" }), env(), 403],
    [new Request("https://gw.example/scan", { method: "POST", body: "{}" }), env(), 403],   // no Origin (curl, bots)
    [post("not json"), env(), 400],
    [post({ target: "127.0.0.1", token: "t" }), env(), 400],
    [post({ target: "ssh://host.example.com", token: "t" }), env(), 400],
    [post({ target: "example.com" }), env(), 400],
    [post({ target: "example.com", token: "t" }), env({ VISITOR_LIMIT: { limit: async () => ({ success: false }) } }), 429],
    [post({ target: "example.com", token: "t" }), env({ GLOBAL_LIMIT: { limit: async () => ({ success: false }) } }), 429],
  ];
  for (const [request, e, status] of cases) {
    const calls = mockFetch();
    const res = await worker.fetch(request, e);
    assert.equal(res.status, status);
    assert.ok(!calls.some((c) => c.url.includes("gitlab")));
  }
  const calls = mockFetch({ human: false });
  assert.equal((await worker.fetch(post({ target: "example.com", token: "bot" }), env())).status, 403);
  assert.equal(calls.length, 1);
});

test("secrets never appear in responses; GitLab failure is reported", async () => {
  mockFetch({ gitlab: 401 });
  const res = await worker.fetch(post({ target: "example.com", token: "t" }), env());
  assert.equal(res.status, 502);
  const text = await res.text();
  assert.ok(!text.includes("glptt") && !text.includes("ts-secret"));
});

test("preflight", async () => {
  const res = await worker.fetch(new Request("https://gw.example/scan", { method: "OPTIONS", headers: { origin: ORIGIN } }), env());
  assert.equal(res.status, 204);
  assert.equal(res.headers.get("access-control-allow-origin"), ORIGIN);
});
