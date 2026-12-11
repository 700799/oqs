# QGuard

A web page where you type a host and press **Scan** to see whether it is
quantum-safe: which protocol versions it accepts, whether it negotiates
post-quantum (ML-KEM) key exchange, which groups and ciphers it supports, what
its certificate is signed with, and what software is serving it.

Written in plain modern JavaScript with no dependencies. The same code runs on
Cloudflare Workers, Vercel, Node, and in GitLab CI. The scanner is also
available as a Python package, `qguard` (see below).

| Target | Example | What is scanned |
| --- | --- | --- |
| HTTPS and any direct-TLS service (SSL VPN portals, cloud APIs, SMTPS, IMAPS, LDAPS) | `example.com`, `vpn.example.com:10443`, `imaps://mail.example.com` | Full TLS scan |
| Mail and directory STARTTLS | `smtp://mx.example.com`, `smtp://mail.example.com:587`, `imap://`, `pop3://`, `ftp://`, `ldap://` | Plaintext upgrade, then the full TLS scan |
| SSH | `ssh://host.example.com` | Key exchange methods, host keys, ciphers, MACs |
| IPsec VPN gateways | `ike://vpn.example.com` | IKEv2 key exchanges, ML-KEM, PPK support |

## Where to run it

| Host | Live scans from the page | Limits to know about |
| --- | --- | --- |
| **Vercel** | Yes, 5-30 seconds | None of the Cloudflare limits below. No UDP, so no `ike://` |
| **Cloudflare Worker** | Yes, 5-30 seconds | Cannot scan sites that are themselves behind Cloudflare; no port 25; no `ike://`; the free plan's 10 ms CPU limit is tight (see below) |
| **Your own server** (`npm start`) | Yes | None; `ike://` works |
| **GitLab Pages** | No: scheduled scans of a fixed list, about two minutes per run | Static hosting; scans run in CI |

The page works out by itself whether live scanning is available.

### Vercel

Import this repository as a Vercel project (no framework, no build command).
`vercel.json` serves `public/` and runs `api/scan.js`. Set the environment
variable `SCAN_SECRET` to a long random string.

### Cloudflare Worker

```sh
npx wrangler secret put SCAN_SECRET      # any long random string
npx wrangler deploy
```

`wrangler.toml` serves `public/` as static assets and routes `/api/scan` to
`src/worker.js`. Platform limits, from Cloudflare's documentation:

* **Sites behind Cloudflare cannot be scanned.** Workers may not open raw TCP
  connections to Cloudflare's own IP ranges, and a large share of websites sit
  behind them. Such scans end with a clear error message.
* **CPU time.** The free plan allows 10 ms of CPU per request. A scan measured
  about 35 ms on a development machine (waiting on the network does not
  count), so expect to need the paid plan.
* **50 connections per request** on the free plan. The scanner keeps to 40 by
  listing the server's ten preferred TLS 1.2 cipher suites and then checking
  only for broken and weak ones; the report says when the list is partial.
* **No UDP and no port 25:** no IKEv2 scans, and `smtp://` only on port 587.
* The certificate's name, dates and algorithms are checked, but Workers cannot
  verify the chain up to a root CA; the page says so.

### Your own machine or server

```sh
npm start                 # http://127.0.0.1:8000  (node bin/serve.mjs [port] [bind-address])
```

### Settings

Environment variables (Worker: `[vars]` in `wrangler.toml` or `wrangler secret put`):

| Name | Meaning |
| --- | --- |
| `SCAN_SECRET` | Signs puzzles and CAPTCHAs. Required on Cloudflare and Vercel, where several instances run |
| `PUBLIC_PROTOCOLS` | Families visitors may scan: `tls,starttls,ssh,ike` (default `tls`) |
| `SCAN_DIFFICULTY` | Proof-of-work difficulty in bits (default 16) |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET` | Use Cloudflare Turnstile instead of the built-in image CAPTCHA |

## Bot and abuse protection

Applied to every scan request from the page, in this order:

* **Same-origin only:** requests that do not come from the page itself (scripts,
  curl, other sites) are refused.
* **Target policy:** host names only, each protocol's standard ports only (so it
  is not a port prober), `denylist.txt` (subdomains included), and only the
  protocol families in `PUBLIC_PROTOCOLS`.
* **Rate limits:** 5 scans per visitor and 40 overall per five minutes.
* **Proof of work:** the browser must solve a signed, single-use puzzle that
  expires in ten minutes; about a second for a person, expensive in bulk.
* **CAPTCHA:** the visitor types five characters from a generated, distorted
  image (`src/captcha.js`). Built in: no account, no third party, one guess per
  image. It stops casual bots; it will not stop someone running OCR, and it is
  not usable without sight. For a stronger and accessible check, set the two
  Turnstile settings and Cloudflare Turnstile replaces the image.
* **Public addresses only:** a target is refused unless it resolves to a globally
  routable IP, so the scanner cannot be pointed at loopback, private ranges,
  link-local or cloud metadata addresses. The check is made on the address
  actually connected to.
* **Cache:** a repeat scan of the same host within 30 minutes returns the stored
  result.
* **Identifiable:** the single HTTP request carries a `qguard` User-Agent.
* **Output handling:** the page renders server-supplied strings as text only.

Rate limits, used puzzles and the cache live in memory, so on serverless hosts
they apply per running instance. For a hard limit, also add a rate-limit rule
for `/api/scan` in the host's firewall (Cloudflare: Security > WAF > Rate
limiting rules; Vercel: Firewall > Rate limiting).

Each visitor's recent results are kept in their own browser; nothing is stored
on the server.

## GitLab Pages (scheduled scans, no live scanning)

GitLab Pages is static hosting, so the scan runs in this project's CI pipeline:

1. The `pages` job runs `node bin/qguard.mjs` against `targets.txt` plus any
   hosts passed in the `TARGETS` pipeline variable.
2. The scanner writes `public/data/results.json`.
3. GitLab Pages publishes `public/`; `public/app.js` renders the report.

The "Scan a site" box then opens this project's **New pipeline** form with
`TARGETS` filled in; a project member presses the button and the result shows
up about two minutes later. The command line applies the same address, port,
protocol and deny-list rules, plus at most 10 ad hoc hosts per run
(`--max-adhoc`) and no rescan of a host within 30 minutes (`--cooldown`).

* Push the repository to a GitLab project; the first pipeline on the default
  branch scans `targets.txt` and deploys the site (URL under **Deploy > Pages**).
* Optional: **Build > Pipeline schedules** to rescan everything periodically.
* To remove a host, run a pipeline with `FORGET=host`.
* Protect the default branch so only maintainers can run pipelines on it.

## What is checked

| Area | Method |
| --- | --- |
| Protocol versions | One ClientHello per version, SSL 3.0 through TLS 1.3 |
| TLS 1.3 groups | ClientHello with an empty `key_share`; the server names the group it picks in a HelloRetryRequest (RFC 8446 section 4.2.8). That group is struck from the list and the question repeated until the server declines. Covers ML-KEM hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), pure ML-KEM, obsolete draft Kyber, and classical ECDH/FFDH groups |
| Group preference | Post-quantum listed first (what browsers send), then classical listed first (does the server enforce PQ?) |
| Cipher suites | Offer all, strike the winner, repeat, for TLS 1.3 and for the highest older version |
| TLS 1.2 key exchange | Curve, DH prime size and signature scheme from the plaintext ServerKeyExchange |
| Post-quantum handshake | When an ML-KEM group is offered, the scanner completes a real key exchange with it (ML-KEM key generation and decapsulation, FIPS 203) and decrypts the server's reply, which proves both sides derived the same secret. Reported as verified, failed, or not testable. Covers `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and pure ML-KEM |
| Certificate | The same handshake (or a classical X25519/P-256 one) decrypts the chain; key type, signature algorithm (ML-DSA, SLH-DSA and composite OIDs recognised), validity, host name. Chain trust is verified on Node only |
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

ML-KEM detection and verification do not depend on the TLS library of the
machine running the scanner. The JavaScript scanner carries its own ML-KEM
(`src/mlkem.js`) and SHA-3 (`src/sha3.js`), because Node 22 and Cloudflare
Workers provide neither; the tests check them against NIST's ACVP vectors
(`test/vectors/mlkem-acvp.json`) and against the platform's SHA-3. The Python
package uses ML-KEM from the `cryptography` library and skips verification on
versions that lack it. This ML-KEM code is not constant-time, which is
acceptable here only because every key is made for one scan of a public server
and then discarded; do not reuse it to protect real secrets.

IKEv2 is different: ML-KEM there is detected from the gateway's answer but not
completed, because finishing it needs the encrypted follow-up exchange.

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
| B | Post-quantum key exchange available, but legacy protocols or ciphers, an untrusted certificate, a classical server preference, ML-KEM-512 as the only or preferred parameter set, or a post-quantum handshake that fails hold it back |
| C | No post-quantum key exchange; otherwise modern TLS 1.3 |
| D | No post-quantum key exchange and a dated setup |
| F | Broken today: SSL 3.0, no TLS 1.2+, or NULL/export/anonymous ciphers |

A classical certificate does not cost a grade below A+: public CAs do not issue
ML-DSA certificates yet, and forged authentication cannot be applied
retroactively to recorded traffic the way broken key exchange can.

The checklist also reports the ML-KEM security level (512 is NIST category 1,
768 is category 3, 1024 is category 5) and whether the key exchange meets
CNSA 2.0 (ML-KEM-1024 preferred, with AES-256 and SHA-384). Pure ML-KEM without
a hybrid is noted but not penalised, because CNSA 2.0 permits it. Each
certificate the server sends is listed as post-quantum or classical.

### Notebook

`notebooks/qguard_tour.ipynb` walks through every component: a scan with the
Python package, the verified handshake, the three ML-KEM parameter sets side by
side, local TLS, STARTTLS, SSH and IKEv2 servers, the JavaScript scanner, the
ML-KEM implementation against NIST vectors and against Python, and the web API
with its abuse controls. Open it from a checkout with Jupyter; it needs
`cryptography`, `ipykernel` and Node 22+.

### Limits

* HTTP/3 is reported when advertised but QUIC is not probed.
* One IP address per host; other load-balancer nodes may differ.
* The certificate chain is read over TLS 1.3 with X25519 or P-256, or from the
  TLS 1.2 handshake; a TLS 1.3-only server that accepts neither group shows no
  certificate.
* Scanning the same IPsec gateway twice within a minute can give an incomplete
  second answer, because gateways throttle unfinished handshakes.
* Many networks block outbound port 25; use port 587 for `smtp://` targets.
* Only scan hosts you are entitled to test. A TLS scan is 20-40 short
  connections; SSH is one connection; IKE is about 15 UDP packets.

## Command line and tests

Needs Node 22 or newer; there is nothing to install.

```sh
node bin/qguard.mjs example.com other.org:8443           # summary on stdout
node bin/qguard.mjs --protocols tls,starttls,ssh,ike ssh://host ike://vpn-host smtp://mx-host:587
node bin/qguard.mjs -f targets.txt -o public/data/results.json
node bin/qguard.mjs --help
npm test                                                  # loopback servers only
```

## Python package (PyPI: `qguard`)

`python/` holds the same scanner as a Python package, for people who want
`pip install qguard` and a `qguard` command or a library. It has the command
line and all four protocol scanners, not the web page.

```sh
pip install qguard
qguard example.com ssh://host --protocols tls,ssh
```

To publish a release (needs a PyPI account and API token):

```sh
cd python
python -m pip install build twine
python -m build
python -m twine upload dist/*
```

The version is `__version__` in `python/qguard/__init__.py`. Tests:
`cd python && python -m unittest`.

## Layout

```
src/scan.js            probe orchestration per host, target and address policy
src/tlsprobe.js        ClientHello builder and server-flight parser
src/tls13.js           real TLS 1.3 key exchange (classical and ML-KEM groups)
src/mlkem.js           ML-KEM-512/768/1024 (FIPS 203), checked against NIST vectors
src/sha3.js            SHA-3 and SHAKE (FIPS 202), needed by ML-KEM
src/x509.js            certificate parsing
src/starttls.js        SMTP/IMAP/POP3/FTP/LDAP upgrade preambles
src/sshprobe.js        SSH banner and KEXINIT reader
src/ikeprobe.js        IKEv2 IKE_SA_INIT prober
src/assess.js          grading, findings and the feature checklist
src/registry.js        groups, cipher suites, OIDs
src/webapi.js          /api/scan logic and bot controls
src/captcha.js         built-in image CAPTCHA
src/net-node.js        network access on Node
src/net-cloudflare.js  network access on Cloudflare Workers
src/worker.js          Cloudflare Worker entry point (wrangler.toml)
api/scan.js            Vercel function (vercel.json)
bin/qguard.mjs        command line scanner
bin/serve.mjs          page + live scanning on one machine
public/                the page
python/                the qguard package for PyPI (command line and library)
targets.txt            hosts scanned on every GitLab run
denylist.txt           hosts never scanned
.gitlab-ci.yml         test + pages jobs
```

## Licence

MIT. See `LICENSE`.
