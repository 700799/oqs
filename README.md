# QGuard

A web page where you type a host and press **Scan** to see whether it is
quantum-safe. The answer is a plain yes, partly or no, with the reason and the
setting that fixes it. Folded away below are the measurements: protocol
versions, post-quantum (ML-KEM) key exchange, groups, ciphers, certificate and
server software.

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

## Where a scan comes from

Straight from the server that runs the page (Vercel, Cloudflare, your own) or the
CI job. There is no relay, proxy or third-party scanning service in between, and
that is on purpose: a relay sees and can change the traffic, so its answer would
not be proof of anything. Two consequences:

* A site that blocks the host's addresses cannot be scanned from there. Use the
  command line from another network for a second opinion.
* A Cloudflare Worker cannot open connections to sites behind Cloudflare. Vercel
  or your own server can, so prefer those for a public scanner.

Lost connections are tried again, and so are failed DNS lookups and up to four
addresses. A server that answers too slowly cannot hold a scan open: each
connection has a time limit, and the web version stops a scan after 35 seconds.
If the key exchange was not fully measured by then, it reports a failure
instead of half an answer.

## Bot and abuse protection

Nothing on the public internet is bot-proof. These measures make abuse slow and
expensive, and keep it from hurting the sites that are scanned.

**Before you open the page to the public,** do two things that the code cannot
do by itself: switch on Turnstile (the two settings above), because programs can
read the built-in image, and add a rate-limit rule for `/api/scan` in the host's
firewall, because the limits below are counted per running instance.

Applied to every scan request from the page, in this order:

* **Same-origin only:** requests that do not come from the page itself (scripts,
  curl, other sites) are refused.
* **Target policy:** host names only, each protocol's standard ports only (so it
  is not a port prober), `denylist.txt` (subdomains included), and only the
  protocol families in `PUBLIC_PROTOCOLS`.
* **Rate limits:** 5 scans per visitor and 40 overall per five minutes. A whole
  IPv6 network (/64) counts as one visitor.
* **Proof of work:** the browser must solve a signed, single-use puzzle that
  expires in ten minutes; about a second for a person, expensive in bulk.
* **CAPTCHA:** the visitor types five characters from a generated, distorted
  image (`src/captcha.js`). Built in: no account, no third party. An image
  belongs to one puzzle, so it is good for one guess and one scan. It stops casual bots; it will not stop someone running OCR, and it is
  not usable without sight. For a stronger and accessible check, set the two
  Turnstile settings and Cloudflare Turnstile replaces the image.
* **Public addresses only:** a target is refused unless it resolves to a globally
  routable IP, so the scanner cannot be pointed at loopback, private ranges,
  link-local or cloud metadata addresses. The check is made on the address
  actually connected to.
* **Cache:** a repeat scan of the same host within 30 minutes returns the stored
  result (one minute after a failed scan). People who ask for the same host at
  the same time share one scan.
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
| Post-quantum handshake | The scanner completes a real key exchange with every ML-KEM group the server accepts (ML-KEM key generation and decapsulation, FIPS 203) and decrypts the server's reply, which proves both sides derived the same secret. Each group is reported as verified, failed, or not testable. Covers `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and pure ML-KEM |
| What current browsers get | A ClientHello with the groups, key shares and signature algorithms Chromium sends. The result can differ from what the server supports: one that only has `SecP384r1MLKEM1024` gives browsers a classical key exchange |
| Requests larger than one packet | An ML-KEM key share makes the ClientHello larger than one packet. The scanner sends it in two pieces, and if that fails, in one piece and without the large key. Servers and firewalls that read only the first piece or drop large messages break current browsers |
| HTTP/3 | When the site advertises HTTP/3, the same browser offer is sent in a QUIC Initial packet (RFC 9001), because QUIC is often served by different software with its own settings. Needs UDP, so not on Cloudflare Workers |
| Other addresses | Up to three more IP addresses of the same name get the browser offer, to find IPv6 or a second node that is set up differently |
| Key reuse, downgrade marker | Two connections with the same "ephemeral" key are reported, and so is a TLS 1.3 server that leaves out the downgrade marker (RFC 8446 section 4.1.3) when it answers in TLS 1.2 |
| Certificate | The same handshake (or a classical X25519/P-256 one) decrypts the chain; key type, signature algorithm (ML-DSA, SLH-DSA and composite OIDs recognised), validity, host name. Chain trust is verified on Node only |
| Serving stack | `HEAD /`: Server/Via headers, CDN fingerprints, HSTS, ALPN, HTTP/3 advertisement |

### SSH

One TCP connection. An SSH server announces every algorithm it accepts in
plaintext before key exchange, so the scanner reads the banner and KEXINIT. If
the server offers `mlkem768x25519-sha256` or `mlkem768nistp256-sha256`, the
scanner completes that key exchange and checks the host key's signature over
it, which only fits if both sides derived the same secret. Then it
disconnects. Post-quantum hybrids recognised: `mlkem768x25519-sha256`,
`sntrup761x25519-sha512` and the other ML-KEM/NTRU Prime/Kyber names. In SSH
the client's order decides, so the report shows what a current OpenSSH client
would negotiate. No login is attempted.

Weak SSH methods are rated with the data of
[ssh-audit](https://github.com/jtesta/ssh-audit), also under their Kerberos
(`gss-...`) and vendor names. Only ratings that hold against today's computers
are used; its warnings about, say, unproven ciphers are not.

### IKEv2 (IPsec)

About 15 UDP packets, all unauthenticated IKE_SA_INIT requests:

* Proposals with and without ML-KEM as an additional key exchange (RFC 9370)
  show whether the gateway takes the post-quantum option.
* Each classical group is tested with a deliberately mismatched key share, so an
  accepting gateway answers `INVALID_KE_PAYLOAD` without doing any Diffie-Hellman
  work.
* `USE_PPK` shows support for post-quantum preshared keys (RFC 8784).
* Weak options (3DES, groups under 2048 bits, and groups 22 to 24, whose
  parameters are of unknown origin, RFC 8247) and IKEv1-only gateways are flagged.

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

Keys that FIPS 203 calls invalid are refused. The code also passes the 2,041
applicable tests of [Wycheproof](https://github.com/C2SP/wycheproof)
(`node tools/wycheproof.mjs`, part of CI).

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
| Accepts post-quantum sized requests | A browser-sized ClientHello gets through even when it arrives in two pieces |
| Post-quantum over HTTP/3 | The QUIC endpoint picks a post-quantum group as well; shown when HTTP/3 is advertised |
| TLS 1.3 | The only TLS version that can carry ML-KEM |
| Forward secrecy | Fresh key pair per session; a broken long-term key does not unlock past sessions |
| ML-DSA / SLH-DSA certificate (FIPS 204 / 205) | Identity signatures a quantum computer cannot forge |
| 256-bit symmetric encryption | Keeps ~128-bit security against Grover's algorithm |
| SHA-384 handshake hashing | Wider margin against quantum hash attacks; CNSA 2.0 |
| SSH: post-quantum hybrid, ML-KEM hybrid, post-quantum host key | The same protections for SSH sessions and host identity |
| IKEv2: ML-KEM additional key exchange (RFC 9370), intermediate exchange (RFC 9242), PPK (RFC 8784) | Quantum-safe keying for IPsec tunnels |

### The answer, and what it leaves out

| Answer | Meaning |
| --- | --- |
| Yes | Current browsers (or SSH or VPN clients) get a post-quantum key exchange. Older ones may not |
| Partly | ML-KEM is offered, but some or all current clients do not get it, or other connections can be broken today |
| No | Every connection uses a classical key exchange |
| Can't tell | Something between the scanner and the site answered in its place |

**Can't tell** protects against a false "yes". Company networks, antivirus
programs and proxies open TLS connections to inspect them, and a scan from such
a network measures them, not the site. They make up a certificate for the site,
which cannot carry proof of being in the public certificate logs (RFC 6962) that
browsers require of every public certificate authority. When a certificate for
the right name on a public address lacks that proof, the scan gives no grade and
names the issuer. If a site is meant to use a certificate authority of its own,
pass `--own-ca`. Internal addresses are exempt.

Every result also lists what a scan from outside cannot show: the connection
from a CDN or load balancer to the servers behind it, and other host names of
the same organisation. In JSON these are `assessment.answer` and
`assessment.limits`.

### Command line

```
www.wikipedia.org                  A   Yes, for current browsers    kex=X25519MLKEM768           tls=1.2/1.3
ssh://old.example.com              C   No                           kex=curve25519-sha256
    Why: Every session uses a classical key exchange, so a session recorded today could be decrypted later by a quantum computer.
    - No post-quantum key exchange
    Fix: Use SSH software that offers mlkem768x25519-sha256 and put that method first. Clients that do not know it still connect with a classical one.
      OpenSSH, sshd_config (needs OpenSSH 9.9 or later; the default since 10.0):
        KexAlgorithms ^mlkem768x25519-sha256
```

`--brief` prints one line per target. The exit code is 0 when every target was
scanned, whatever its grade, 1 when at least one could not be (unreachable,
refused, or intercepted), and 2 when there was nothing to scan or an option is
wrong. `--ignore-errors` turns 1 into 0.

### Grades

| Grade | Meaning |
| --- | --- |
| A+ | Post-quantum key exchange by default and a post-quantum certificate chain |
| A | Post-quantum key exchange by default; TLS 1.2+ only; no broken ciphers |
| B | Post-quantum key exchange available, but something holds it back (see below) |
| C | No post-quantum key exchange; otherwise modern TLS 1.3 |
| D | No post-quantum key exchange and a dated setup |
| F | Broken today: SSL 3.0, no TLS 1.2+, NULL/export/anonymous ciphers, or RSA or DH keys under 1024 bits |
| ? | Not graded: something else answered in place of the site |

A server with ML-KEM gets a B instead of an A when:

* **ML-KEM does not reach everyone:** the server prefers a classical group,
  current browsers end up with one, HTTP/3 or another address of the same name
  is still classical, or a browser-sized request does not get through.
* **ML-KEM does not work or is thin:** the post-quantum handshake fails, or
  ML-KEM-512 is the only or preferred parameter set.
* **It is breakable without a quantum computer:** legacy protocols or ciphers,
  DH or RSA keys under 2048 bits, a SHA-1 or MD5 signed certificate, TLS 1.2
  with static RSA only, or a certificate that is not trusted.

The same weaknesses turn a C into a D. A failure counts against a server only
after it repeats and a control connection works, so a lost packet does not cost
a grade. Reused keys, a missing downgrade marker and an extra ML-KEM group that
does not work are reported as warnings without changing the grade.

When ML-KEM is offered but visitors do not get it, the verdict reads "Partly
quantum-safe" and the summary says why.

A classical certificate does not cost a grade below A+: public CAs do not issue
ML-DSA certificates yet, and forged authentication cannot be applied
retroactively to recorded traffic the way broken key exchange can.

The checklist also reports the ML-KEM security level (512 is NIST category 1,
768 is category 3, 1024 is category 5) and whether the key exchange meets
CNSA 2.0 (ML-KEM-1024 preferred, with AES-256 and SHA-384). Pure ML-KEM without
a hybrid is noted but not penalised, because CNSA 2.0 permits it. Each
certificate the server sends is listed as post-quantum or classical.

### How to fix it

When clients get no post-quantum key exchange, the report adds the setting that
turns it on, for the server software the scan recognised, or for the usual ones.
The groups follow [TLSRef](https://tlsref.org), the successor of Mozilla's TLS
guide. Every setting was tried on the real server: nginx, Apache, HAProxy,
Caddy, Postfix, Dovecot, OpenSSH and strongSwan. In JSON it is
`assessment.advice`.

### Crypto inventory (CBOM)

```sh
node bin/qguard.mjs example.com --cbom inventory.cdx.json     # or: qguard example.com --cbom ...
```

writes the protocols, algorithms, keys and certificates found as a
[CycloneDX](https://cyclonedx.org/capabilities/cbom/) 1.6 cryptographic bill of
materials, with each algorithm's NIST quantum security level, for tools that
read that format. The page has a download button for the same file.

### Notebook

`notebooks/qguard_tour.ipynb` walks through every component: a scan with the
Python package, the verified handshake, the three ML-KEM parameter sets side by
side, local TLS, STARTTLS, SSH and IKEv2 servers, the JavaScript scanner, the
ML-KEM implementation against NIST vectors and against Python, and the web API
with its abuse controls. Open it from a checkout with Jupyter; it needs
`cryptography`, `ipykernel` and Node 22+.

### Limits

* An interception is recognised by what the box leaves out of its certificate. One
  that copied the site's public-log proof into a made-up certificate would not
  be noticed: the proof is looked for, its signature is not checked.
* HTTP/3 is asked which group it picks; its handshake is not completed.
* The full scan covers one IP address per host. Up to three others are asked
  one question each, and nodes behind the same address may still differ.
* The certificate chain is read over TLS 1.3 with X25519 or P-256, or from the
  TLS 1.2 handshake; a TLS 1.3-only server that accepts neither group shows no
  certificate.
* A scan leaves up to four unfinished handshakes on an IPsec gateway. strongSwan
  ignores an address that has five, so wait half a minute before scanning the
  same gateway again.
* Many networks block outbound port 25; use port 587 for `smtp://` targets.
* With a connection cap (Cloudflare), the TLS 1.2 curve list can be partial and
  extra ML-KEM groups may stay unverified. The main group is always checked.
* On a very bad line (one connection in five lost) one scan in several hundred
  can still blame the server wrongly. Scan again before acting on a surprise.
* Only scan hosts you are entitled to test. A TLS scan is about 20-70 short
  connections; SSH is one connection; IKE is about 15 UDP packets.

## Command line and tests

Needs Node 22 or newer; there is nothing to install.

```sh
node bin/qguard.mjs example.com other.org:8443           # summary on stdout
node bin/qguard.mjs --protocols tls,starttls,ssh,ike ssh://host ike://vpn-host smtp://mx-host:587
node bin/qguard.mjs -f targets.txt -o public/data/results.json
node bin/qguard.mjs --help
npm test                                                  # loopback servers only
python3 tools/parity.py | node tools/parity.mjs           # both graders on random results
node tools/wycheproof.mjs                                 # downloads pinned test vectors
```

`TESTING.md` explains every test, which checks were considered, and why some
were rejected.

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
src/chacha.js          ChaCha20-Poly1305, which WebCrypto lacks
src/quicprobe.js       QUIC Initial packets: which group HTTP/3 picks
src/x509.js            certificate parsing
src/starttls.js        SMTP/IMAP/POP3/FTP/LDAP upgrade preambles
src/sshprobe.js        SSH algorithm lists and ML-KEM key exchange
src/ikeprobe.js        IKEv2 IKE_SA_INIT prober
src/assess.js          grading, findings and the feature checklist
src/advice.js          settings that turn ML-KEM on, per server software
src/ssh-ratings.js     weak SSH methods, generated from ssh-audit's data
src/registry.js        groups, cipher suites, OIDs
src/webapi.js          /api/scan logic and bot controls
src/captcha.js         built-in image CAPTCHA
src/net-node.js        network access on Node
src/net-cloudflare.js  network access on Cloudflare Workers
src/worker.js          Cloudflare Worker entry point (wrangler.toml)
api/scan.js            Vercel function (vercel.json)
bin/qguard.mjs        command line scanner
bin/serve.mjs          page + live scanning on one machine
public/                the page; scene.js draws the picture, cbom.js writes the CycloneDX inventory
python/                the qguard package for PyPI (command line and library)
tools/                 checks (graders agree, Wycheproof, CycloneDX schema) and the SSH ratings generator
targets.txt            hosts scanned on every GitLab run
denylist.txt           hosts never scanned
.gitlab-ci.yml         test + pages jobs
```

## Credits

* [ssh-audit](https://github.com/jtesta/ssh-audit) (MIT): the SSH ratings, with
  its licence text in the two generated files.
* [Wycheproof](https://github.com/C2SP/wycheproof) (Apache 2.0): test vectors,
  downloaded when the check runs and not stored here.
* [CycloneDX](https://github.com/CycloneDX/specification) (Apache 2.0): the
  inventory format; its schema is downloaded when the check runs.
* [TLSRef](https://github.com/tlsref) (MPL 2.0): the recommended groups. The
  settings are our own and no TLSRef code or data is included.

## Licence

MIT. See `LICENSE`. The font in `public/fonts` is [Chakra Petch](https://github.com/m4rc1e/Chakra-Petch), under
the SIL Open Font License (`public/fonts/OFL.txt`).
