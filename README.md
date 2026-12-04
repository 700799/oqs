# PQ Scan

A GitLab Pages site that reports whether servers are quantum-safe: which
protocol versions they accept, whether they negotiate post-quantum (ML-KEM)
key exchange, which groups and ciphers they support, what their certificate is
signed with, and what software is serving them.

| Target | Example | What is scanned |
| --- | --- | --- |
| HTTPS and any direct-TLS service (SSL VPN portals, cloud APIs, SMTPS, IMAPS, LDAPS) | `example.com`, `vpn.example.com:10443`, `imaps://mail.example.com` | Full TLS scan |
| Mail and directory STARTTLS | `smtp://mx.example.com`, `smtp://mail.example.com:587`, `imap://`, `pop3://`, `ftp://`, `ldap://` | Plaintext upgrade, then the full TLS scan |
| SSH | `ssh://host.example.com` | Key exchange methods, host keys, ciphers, MACs |
| IPsec VPN gateways | `ike://vpn.example.com` | IKEv2 key exchanges, ML-KEM, PPK support |

## Three ways to run it

| Mode | What the visitor does | Result in | Needs |
| --- | --- | --- | --- |
| **Instant** (simplest) | Types a host, presses Scan | 5-30 seconds | Vercel, or any machine with Python (`serve.py`) |
| GitLab Pages + gateway | Types a host, passes a human check, presses Scan | 1-2 minutes | GitLab project + Cloudflare Worker (`worker/`) |
| GitLab Pages only | Members start scans from the pipeline form | 1-2 minutes | GitLab project |

The page works out which mode it is in by itself.

## Instant mode

The page calls its own `/api/scan`, which runs the scanner and returns the
result directly. Each visitor's recent scans are kept in their own browser;
nothing is stored on the server.

**Vercel:** import this repository as a Vercel project (no framework, no build
command). `vercel.json` already serves `public/` and runs `api/scan.py`. Set
the environment variable `SCAN_SECRET` to a long random string.

**Your own machine or server:**

```sh
pip install -r requirements.txt
python serve.py                 # http://127.0.0.1:8000
```

Bot and abuse protection in instant mode:

* **Same-origin only:** requests that do not come from the page itself (scripts,
  curl, other sites) are refused.
* **Proof of work:** before every scan the browser must solve a signed,
  single-use puzzle that expires in three minutes; about a second for a person,
  expensive for anyone scanning in bulk. No account or third party needed.
* **Rate limits:** 5 scans per visitor and 40 overall per five minutes.
* **CAPTCHA:** every scan requires typing five characters from a generated,
  distorted image (`scanner/captcha.py`). It is built in: no account, no third
  party, one guess per image. It stops casual bots; it will not stop someone
  running OCR, and it is not usable without sight. For a stronger and
  accessible check, set `TURNSTILE_SECRET` and `TURNSTILE_SITE_KEY`, and
  Cloudflare Turnstile replaces the image.
* **Scanner rules:** public addresses and standard ports only, `denylist.txt`,
  TLS only unless `PUBLIC_PROTOCOLS` says otherwise (`tls,starttls,ssh,ike`),
  and a repeat scan of the same host within 30 minutes returns the cached result.

Rate limits and the cache live in memory, so on serverless hosting they apply
per running instance. For a hard limit, also add a rate-limit rule for
`/api/scan` in the host's firewall (Vercel: Firewall > Rate limiting).

## GitLab Pages mode: how it works

GitLab Pages is static hosting, and a browser cannot open raw TLS connections,
so the scan itself runs in this project's CI pipeline:

1. The `pages` job runs `python -m scanner` against `targets.txt` plus any
   hosts passed in the `TARGETS` pipeline variable.
2. The scanner writes `public/data/results.json`.
3. GitLab Pages publishes `public/`; `public/app.js` renders the report.

The "Scan a site" box on the page validates the host name and opens this
project's **New pipeline** form with `TARGETS` filled in. A project member
presses the button, and the result shows up on the site about two minutes
later. Hosts scanned that way are carried over from the previously published
report, so they stay listed.

## Deploying on GitLab

1. Create a GitLab project and push this repository to it (or use
   *New project > Import project > Repository by URL*).
2. The first pipeline on the default branch scans `targets.txt` and deploys the
   site. The URL is under **Deploy > Pages**.
3. Optional: **Build > Pipeline schedules** to rescan everything periodically.

Notes:

* Remembering ad hoc hosts works by downloading the previous
  `data/results.json` from the live site. If Pages access control makes the site
  private, that download fails and only `targets.txt` plus `TARGETS` are kept;
  put hosts you care about in `targets.txt`.
* To remove a host, run a pipeline with `FORGET=host` (and delete it from
  `targets.txt` if it is there).
* The runner needs outbound TCP to the targets. GitLab.com shared runners have it.

## What is checked

| Area | Method |
| --- | --- |
| Protocol versions | One ClientHello per version, SSL 3.0 through TLS 1.3 |
| TLS 1.3 groups | One ClientHello per group with an empty `key_share`; a supporting server names the group in a HelloRetryRequest (RFC 8446 section 4.2.8). Covers ML-KEM hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), pure ML-KEM, obsolete draft Kyber, and classical ECDH/FFDH groups |
| Group preference | Two probes: post-quantum listed first (what browsers send) and classical listed first (does the server enforce PQ?) |
| Cipher suites | Offer all, strike the winner, repeat, for TLS 1.3 and for the highest older version |
| TLS 1.2 key exchange | Curve, DH prime size and signature scheme from the plaintext ServerKeyExchange |
| Certificate | Full handshake via Python `ssl`; key type, signature algorithm (ML-DSA, SLH-DSA and composite OIDs recognised), validity, trust |
| Serving stack | `HEAD /`: Server/Via headers, CDN fingerprints, HSTS, ALPN, HTTP/3 advertisement |

### SSH

One TCP connection. An SSH server announces every algorithm it accepts in
plaintext before key exchange, so the scanner reads the banner and KEXINIT and
disconnects. Post-quantum hybrids recognised: `mlkem768x25519-sha256`,
`sntrup761x25519-sha512` and the other ML-KEM/NTRU Prime/Kyber names. In SSH
the client's order decides, so the report shows what a current OpenSSH client
would negotiate. No login is attempted.

### IKEv2 (IPsec)

About 15 UDP packets, all unauthenticated IKE_SA_INIT requests:

* Proposals with and without ML-KEM as an additional key exchange (RFC 9370)
  show whether the gateway takes the post-quantum option.
* Each classical group is tested with a deliberately mismatched key share, so an
  accepting gateway answers `INVALID_KE_PAYLOAD` without doing any Diffie-Hellman
  work.
* `USE_PPK` shows support for post-quantum preshared keys (RFC 8784).
* Weak options (3DES, groups under 2048 bits) and IKEv1-only gateways are flagged.

Authentication happens in the encrypted IKE_AUTH exchange and cannot be seen.
Gateways that only answer known peer addresses appear as "no answer".
WireGuard (silent to strangers, no negotiation) and OpenVPN (handshake usually
wrapped in `tls-crypt`) cannot be checked from outside.

SSH and IKE use the same grades: A needs a post-quantum key exchange and no
weak algorithms, C is clean but classical, D is classical with weak algorithms.

Because the TLS group probes never complete a handshake, ML-KEM detection does not
depend on the OpenSSL version of the machine running the scanner.

### Quantum-safe feature checklist

Every result lists each quantum-safe feature with Yes / Partly / No, what was
found, and a plain-language "What it does". The page also has a glossary of all
of them.

| Feature | What it does |
| --- | --- |
| ML-KEM key exchange (FIPS 203) | Agrees the session key with a method Shor's algorithm cannot break; stops "harvest now, decrypt later" |
| Hybrid key exchange (`X25519MLKEM768` etc.) | Classical and post-quantum exchange combined; an attacker must break both |
| Post-quantum by default | Server picks the post-quantum group whenever a client offers it |
| TLS 1.3 | The only TLS version that can carry ML-KEM |
| Forward secrecy | Fresh key pair per session; a broken long-term key does not unlock past sessions |
| ML-DSA / SLH-DSA certificate (FIPS 204 / 205) | Identity signatures a quantum computer cannot forge |
| 256-bit symmetric encryption | Keeps ~128-bit security against Grover's algorithm |
| SHA-384 handshake hashing | Wider margin against quantum hash attacks; CNSA 2.0 |
| SSH: post-quantum hybrid, ML-KEM hybrid, post-quantum host key | The same protections for SSH sessions and host identity |
| IKEv2: ML-KEM additional key exchange (RFC 9370), intermediate exchange (RFC 9242), PPK (RFC 8784) | Quantum-safe keying for IPsec tunnels |

### Grades

| Grade | Meaning |
| --- | --- |
| A+ | Post-quantum key exchange by default and a post-quantum certificate chain |
| A | Post-quantum key exchange by default; TLS 1.2+ only; no broken ciphers |
| B | Post-quantum key exchange available, but legacy protocols or ciphers, an untrusted certificate, or a classical server preference hold it back |
| C | No post-quantum key exchange; otherwise modern TLS 1.3 |
| D | No post-quantum key exchange and a dated setup |
| F | Broken today: SSL 3.0, no TLS 1.2+, or NULL/export/anonymous ciphers |

A classical certificate does not cost a grade below A+: public CAs do not issue
ML-DSA certificates yet, and forged authentication cannot be applied
retroactively to recorded traffic the way broken key exchange can.

## One-click scanning for visitors (optional)

Out of the box only project members can start a scan. To let any visitor type
a host and press **Scan**, deploy the small gateway in `worker/` (a Cloudflare
Worker; the free plan is enough). It is the only thing that holds the GitLab
trigger token, and it forwards a request only when all of these pass:

1. the request comes from your Pages site's origin;
2. a Cloudflare Turnstile check (CAPTCHA replacement) confirms a human;
3. rate limits: 3 scans a minute per visitor, 20 a minute overall;
4. the target is a real DNS name for an allowed protocol (TLS only by default;
   no IP addresses, no paths).

The scanner then applies its own limits (public addresses, standard ports,
deny list, 30-minute cooldown per host). The page shows progress and opens the
result when the pipeline has published it, usually one to two minutes later.

Setup:

1. **GitLab trigger token:** Settings > CI/CD > Pipeline trigger tokens > Add.
   Note the token and the project ID (Settings > General).
2. **Turnstile:** in the Cloudflare dashboard, Turnstile > Add widget, with your
   Pages hostname (for example `yourname.gitlab.io`). Note the site key
   (public) and secret key.
3. **Deploy the gateway:**
   ```sh
   cd worker
   # edit wrangler.toml: ALLOWED_ORIGIN, GITLAB_PROJECT_ID, GITLAB_REF
   npx wrangler secret put TURNSTILE_SECRET
   npx wrangler secret put GITLAB_TRIGGER_TOKEN
   npx wrangler deploy          # prints the gateway URL
   ```
4. **Tell the site:** in GitLab, Settings > CI/CD > Variables, add
   `SCAN_API_URL` (the gateway URL) and `TURNSTILE_SITE_KEY`. Neither is
   secret. Run a pipeline; the Scan button is now live.

`ALLOWED_ORIGIN` is the scheme and host only (`https://yourname.gitlab.io`),
even when the site lives under a path. To let visitors scan SSH, IKE or mail
servers too, set `PUBLIC_PROTOCOLS` in `wrangler.toml` (for example
`tls,starttls,ssh`). To switch public scanning off, delete the two CI
variables or revoke the trigger token.

`node --test worker/test.mjs` runs the gateway's tests.

## Abuse controls

Built into the scanner (all on in CI):

* **Who can scan:** only people who can run pipelines in this project, unless
  you deploy the gateway above, which adds a human check and rate limits for
  visitors.
* **Public addresses only:** a target is refused unless it resolves to a globally
  routable IP, so the runner cannot be pointed at loopback, private ranges,
  link-local or cloud metadata addresses. The check is made on the address
  actually connected to.
* **Standard ports only:** per protocol: TLS on 443, 8443, 993, 465 and similar;
  SMTP 25/587; SSH 22/2222; IKE 500/4500. Other ports need `--any-port`, so it
  is not a port prober.
* **Protocols are switchable:** SSH and IKE scanning is off in the CLI by default
  and enabled in CI through the `PROTOCOLS` variable (`tls,starttls,ssh,ike`).
  Remove `ssh` or `ike` there to turn those probes off.
* **Volume:** at most 10 ad hoc hosts per run (`--max-adhoc`), no rescan of the
  same host within 30 minutes (`--cooldown`), 150 hosts in total.
* **Opt-out:** hosts in `denylist.txt` (and their subdomains) are never scanned
  and their stored results are dropped.
* **Identifiable:** the single HTTP request carries a `pq-scan` User-Agent with
  this project's URL.
* **Input handling:** targets are validated as host names before use, and the
  page renders server-supplied strings as text only.

GitLab settings worth applying:

* Protect the default branch and set *Allowed to merge/push* to maintainers, so
  only they can run pipelines on it (and edit the limits above).
* The only trigger token should be the one stored as a secret in the gateway.
  Never put a token in the page or in a CI variable the page can read.
* If the project is public, keep *Settings > General > Visibility > CI/CD* on
  "Only project members" so job logs are not public.

### Limits

* HTTP/3 is reported when advertised but QUIC is not probed.
* One IP address per host; other load-balancer nodes may differ.
* Many networks, including GitLab.com shared runners at times, block outbound
  port 25; use port 587 or a self-hosted runner for `smtp://` targets.
* Only scan hosts you are entitled to test. A TLS scan is about 60-80 short
  connections, which a mail server may rate-limit; SSH is one connection; IKE is
  about 15 UDP packets.

## Running locally

```sh
pip install -r requirements.txt
python -m scanner example.com other.org:8443            # summary on stdout
python -m scanner --protocols tls,starttls,ssh,ike ssh://host ike://vpn-host smtp://mx-host:587
python -m scanner -f targets.txt -o public/data/results.json
python -m http.server -d public 8000                    # then open http://localhost:8000
python -m unittest -v                                   # tests (loopback servers only)
```

## Layout

```
api/scan.py           instant-scan endpoint (Vercel function)
serve.py              run page + instant scanning on one machine
scanner/webapi.py     instant-scan API logic and bot controls
scanner/captcha.py    built-in image CAPTCHA
worker/               optional gateway for one-click scans on GitLab Pages
scanner/tlsprobe.py   ClientHello builder and server-flight parser
scanner/scan.py       probe orchestration per host
scanner/starttls.py   SMTP/IMAP/POP3/FTP/LDAP upgrade preambles
scanner/sshprobe.py   SSH banner and KEXINIT reader
scanner/ikeprobe.py   IKEv2 IKE_SA_INIT prober
scanner/assess.py     grading and findings
scanner/certinfo.py   certificate parsing
scanner/registry.py   groups, cipher suites, OIDs
public/               the static site
targets.txt           hosts scanned on every run
denylist.txt          hosts never scanned
.gitlab-ci.yml        test + pages jobs
```
