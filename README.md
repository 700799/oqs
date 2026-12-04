# PQ Scan

A GitLab Pages site that reports whether websites are quantum-safe: which TLS
versions they accept, whether they negotiate post-quantum (ML-KEM) key
exchange, which groups and cipher suites they support, what their certificate
is signed with, and what software is serving them.

## How it works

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

Because the group probes never complete a handshake, ML-KEM detection does not
depend on the OpenSSL version of the machine running the scanner.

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

### Limits

* TLS over TCP only. HTTP/3 is reported when advertised but QUIC is not probed.
* One IP address per host; other load-balancer nodes may differ.
* No STARTTLS (SMTP, IMAP, ...).
* Only scan hosts you are entitled to test. A scan is about 60-80 short
  connections.

## Running locally

```sh
pip install -r requirements.txt
python -m scanner example.com other.org:8443            # summary on stdout
python -m scanner -f targets.txt -o public/data/results.json
python -m http.server -d public 8000                    # then open http://localhost:8000
python -m unittest -v                                   # tests (loopback servers only)
```

## Layout

```
scanner/tlsprobe.py   ClientHello builder and server-flight parser
scanner/scan.py       probe orchestration per host
scanner/assess.py     grading and findings
scanner/certinfo.py   certificate parsing
scanner/registry.py   groups, cipher suites, OIDs
public/               the static site
targets.txt           hosts scanned on every run
.gitlab-ci.yml        test + pages jobs
```
