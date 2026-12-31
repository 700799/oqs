# Is your server quantum-safe? Check it in one command with qguard

*A hands-on guide to the `qguard` Python package: what it tests, how to read the result, and how to use it in scripts and CI.*

---

Someone recording your encrypted traffic today cannot read it. But they can keep it. If a large enough quantum computer is ever built, the key exchange that protected that traffic (X25519, P-256, classic Diffie-Hellman) can be broken, and the recording opens. This is called "harvest now, decrypt later", and it is the reason browsers, CDNs and OpenSSH have already moved to a new kind of key exchange: **ML-KEM**, standardised by NIST as FIPS 203.

Whether *your* server has moved is a different question. It depends on your TLS library version, your load balancer, your CDN settings, and sometimes on one line of configuration. `qguard` answers it from the outside, the way a client would see it.

## Install

```sh
pip install qguard
```

It needs Python 3.10 or newer. The only dependency is `cryptography`.

## Your first scan

```sh
qguard www.wikipedia.org
```

```
www.wikipedia.org                  A   Yes, for current browsers    kex=X25519MLKEM768           tls=1.2/1.3
```

One line per host: the grade, a plain answer to "is it quantum-safe?", the key exchange group a modern browser would get, and the TLS versions accepted. When something needs attention, the reason and the setting that fixes it follow underneath.

`X25519MLKEM768` is a **hybrid**: the classic X25519 exchange and ML-KEM-768 run together, and the session key depends on both. If either one holds, the session is safe. It is what Chrome, Firefox, Edge and Safari offer by default today.

## What the grades mean

| Grade | Meaning |
|---|---|
| A+ | Post-quantum key exchange by default **and** a post-quantum certificate chain |
| A | Post-quantum key exchange by default, TLS 1.2 or newer only, no broken ciphers |
| B | Post-quantum key exchange is there, but something holds it back |
| C | No post-quantum key exchange; otherwise modern TLS 1.3 |
| D | No post-quantum key exchange and a dated setup |
| F | Broken today: SSL 3.0, no TLS 1.2+, or NULL, export or anonymous ciphers |
| ? | Not graded: something else answered in place of the site (see below) |

Things that pull an A down to B: TLS 1.0 or 1.1 still switched on, weak ciphers, an untrusted certificate, a server that supports ML-KEM but prefers a classical group, or ML-KEM-512 as the only or preferred size.

Almost nobody gets an A+ yet. Public certificate authorities do not issue post-quantum (ML-DSA) certificates, so an A is the practical top mark for a public website. That is less alarming than it sounds: a forged signature cannot be applied to traffic recorded in the past, so certificates are a smaller and later problem than key exchange.

## The full report

```sh
qguard www.wikipedia.org --json
```

This prints everything as JSON: every protocol version tried, every TLS 1.3 group and cipher suite accepted, the certificate chain, findings, and a checklist. The checklist is the quickest part to read:

```
yes      Post-quantum key exchange (ML-KEM)
yes      Hybrid key exchange
yes      Post-quantum by default
yes      TLS 1.3
yes      Forward secrecy
no       Post-quantum certificate (ML-DSA / SLH-DSA)
partial  256-bit symmetric encryption
yes      SHA-384 handshake hashing
yes      ML-KEM security level
no       CNSA 2.0 key exchange (ML-KEM-1024)
```

Each line comes with a plain-language note on what the feature does and a detail specific to the server.

### It does not just take the server's word for it

Many scanners stop at "the server lists an ML-KEM group". qguard goes one step further. When a server offers ML-KEM, it performs a **real key exchange**: it generates an ML-KEM key pair, sends it, decapsulates the server's answer, derives the TLS 1.3 handshake keys, and decrypts the server's reply. That last step only works if both sides computed the same secret.

The result is in the report:

```json
"pq_handshake": {"group": "X25519MLKEM768", "verified": true, "error": null}
```

- `true`: post-quantum key exchange works, end to end.
- `false`: the server advertises the group, but the exchange failed while a classical one succeeded. This caps the grade at B, because real clients may fail or fall back.
- `null`: it could not be tested either way; no penalty.

### It checks what browsers actually get

Supporting ML-KEM and delivering it are different things. From version 2.2, qguard also sends the request a current browser sends and reports what comes back:

- **The group a browser ends up with.** A server that only has `SecP384r1MLKEM1024` supports post-quantum key exchange, yet gives browsers a classical one, because browsers do not offer that group.
- **Large requests.** An ML-KEM key makes the first message larger than one network packet. Some servers and firewalls read only the first piece, or drop it, and browsers then fail to connect.
- **HTTP/3 and other addresses.** HTTP/3 and IPv6 are often served by different software. One of them can still be classical while the main address looks fine.

A problem with any of these holds the grade at B, and the finding says which one it is.

### It notices when something is in the way

Many company networks and some antivirus programs open TLS connections to inspect them. A scan from behind one measures that box, not the site, and can report a perfect result for a server that has no ML-KEM at all. It happened while qguard itself was being tested.

From version 2.4, qguard looks for proof that the certificate is in the public logs browsers insist on. A box that makes up certificates cannot provide it. Without that proof there is no grade, and the answer is "Can't tell". Scan again from another network, or add `--own-ca` if your site uses a certificate authority of its own.

## 512, 768 or 1024?

ML-KEM comes in three sizes.

| | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|
| NIST security category | 1 (about AES-128) | 3 (about AES-192) | 5 (about AES-256) |
| Public key | 800 bytes | 1,184 bytes | 1,568 bytes |
| Ciphertext | 768 bytes | 1,088 bytes | 1,568 bytes |

- **768** is NIST's recommended default and what nearly every public deployment uses.
- **1024** is required by CNSA 2.0, the US profile for national security systems. The "CNSA 2.0 key exchange" line in the checklist says `yes` when a server prefers ML-KEM-1024 with AES-256 and SHA-384.
- **512** has the thinnest margin. A server that offers only ML-KEM-512, or prefers it over a stronger size, gets a warning and no better than a B.

## Use it from Python

```python
from qguard.scan import scan

result = scan("example.com")

if result["status"] != "ok":
    print("Scan failed:", result["error"])
else:
    a = result["assessment"]
    print(a["grade"], "- quantum-safe?", a["answer"]["text"])
    print("Modern clients get:", a["default_group"])

    for finding in a["findings"]:
        print(finding["severity"], "-", finding["title"])

    for feature in a["features"]:
        print(feature["status"].ljust(8), feature["name"])
```

`scan()` never raises for a host that is down or misbehaving; it returns a result with `status` set to `"error"` and a reason. Useful keys in a successful result:

| Key | Contents |
|---|---|
| `assessment` | `grade`, `answer`, `summary`, `findings`, `advice` (settings that fix it), `limits`, `features` |
| `protocols` | SSL 3.0 through TLS 1.3, each marked supported or not |
| `tls13` | Groups, cipher suites, the server's preference, `pq_handshake` |
| `tls12` | Cipher suites, curves, Diffie-Hellman size |
| `certificate` | The chain, and whether it is trusted |
| `modern_client` | The key exchange a current browser gets, and whether its large request gets through |
| `http3`, `other_addresses` | The group picked over HTTP/3 and at the other IP addresses |
| `http` | Server software fingerprint, HSTS |

## Scan many hosts

Put one target per line in a file; `#` starts a comment.

```
# targets.txt
example.com
api.example.com:8443
smtp://mx.example.com
```

```sh
qguard -f targets.txt -o report.json
```

Hosts are scanned four at a time by default (`-j` changes that). Each scan opens a few dozen short connections and sends no application data.

## A gate in CI

Because the result is plain JSON, a deployment check is a few lines:

```python
import sys
from qguard.scan import scan

ALLOWED = {"A+", "A"}
failed = False
for host in ["www.example.com", "api.example.com"]:
    result = scan(host)
    grade = result.get("assessment", {}).get("grade", "error")
    print(host, grade)
    failed |= grade not in ALLOWED
sys.exit(1 if failed else 0)
```

Run it after a deploy, or on a schedule. A TLS library upgrade or a changed load balancer setting can quietly remove ML-KEM, and this is how you find out the same day.

The command line has an exit code for scripts too: 0 when every target was scanned, whatever its grade, and 1 when one could not be.

## Not just websites

**Mail.** STARTTLS services are upgraded first, then scanned like any TLS server:

```sh
qguard smtp://mx.example.com smtp://mail.example.com:587 imap://mail.example.com
```

**SSH and VPN gateways.** These are off until you ask for them:

```sh
qguard --protocols tls,ssh,ike ssh://bastion.example.com ike://vpn.example.com
```

For SSH, qguard reads the algorithms the server offers in a single connection, without logging in. It recognises `mlkem768x25519-sha256` and `sntrup761x25519-sha512`, the hybrids OpenSSH ships. For IKEv2 it checks for ML-KEM as an additional key exchange (RFC 9370) and post-quantum preshared keys (RFC 8784).

One difference to keep in mind: for TLS and for SSH with `mlkem768x25519-sha256`, qguard completes the key exchange. For IKEv2 it reports what the gateway accepts and stops there.

## Built-in limits

A scanner is a tool that makes connections to other people's machines, so qguard is conservative by default:

- Targets must resolve to **public addresses**. Loopback, private ranges, cloud metadata addresses and IPv6 forms that wrap a private IPv4 address are refused. `--allow-private` lifts this for your own lab.
- Only each protocol's **standard ports** are allowed unless you pass `--any-port`.
- `--denylist FILE` names hosts that must never be scanned, subdomains included.
- SSH and IKE need an explicit `--protocols`.

Scan what you run, or what you have permission to test.

## I got a C. Now what?

A C means TLS 1.3 works but only classical key exchange is accepted. qguard prints the setting for your server software when it recognises it. The usual fixes:

- **OpenSSL 3.5 or newer** enables `X25519MLKEM768` by default. Upgrading the library, and the web server built against it, is often all it takes.
- **nginx, Apache, HAProxy**: if you set the curve or group list by hand (for example `ssl_ecdh_curve`), add `X25519MLKEM768` at the front. A hand-written list is the most common reason a modern server still has no ML-KEM.
- **Behind a CDN or cloud load balancer**: the setting is the provider's. Most large CDNs have it on by default; some load balancers need a newer TLS policy selected.
- **OpenSSH 9.9 or newer** offers `mlkem768x25519-sha256`; 10.0 makes it the default.

Then scan again. The line you are looking for:

```
example.com                        A   Yes, for current browsers    kex=X25519MLKEM768           tls=1.2/1.3
```

## What it does not tell you

- It tests from where you run it. A server behind geo-routing or a split CDN setup can answer differently elsewhere.
- It checks the TLS endpoint, not what happens behind it. Traffic from your CDN to your origin is a separate connection that needs its own scan.
- For HTTP/3 it reads which group the server picks; it does not complete that handshake.
- An A is about key exchange. Certificates everywhere are still RSA or ECDSA, and will be until certificate authorities issue post-quantum ones.

## Links

- Source, tests and a Jupyter notebook that walks through every component: https://github.com/700799/qguard
- NIST FIPS 203, the ML-KEM standard: https://csrc.nist.gov/pubs/fips/203/final

qguard is MIT licensed.
