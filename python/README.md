# qguard

Checks whether a server is quantum-safe: which protocol versions it accepts,
whether it negotiates post-quantum (ML-KEM) key exchange, which groups and
ciphers it supports, and what its certificate is signed with. Covers TLS, mail
STARTTLS, SSH and IKEv2 (IPsec) gateways.

```sh
pip install qguard

qguard example.com other.org:8443
qguard --protocols tls,starttls,ssh,ike ssh://host ike://vpn-host smtp://mx-host:587
qguard example.com --json            # full report
qguard -f targets.txt -o report.json
qguard example.com --cbom inventory.cdx.json   # CycloneDX 1.6 crypto inventory
```

```
www.wikipedia.org                  A   Yes, for current browsers    kex=X25519MLKEM768           tls=1.2/1.3
```

A result that needs attention also gets the reason and the setting that fixes
it (`--brief` leaves them out). The exit code is 0 when every target was
scanned, whatever its grade, 1 when at least one could not be, and 2 when there
was nothing to scan or an option is wrong. `--ignore-errors` turns 1 into 0.

From Python:

```python
from qguard.scan import scan

result = scan("example.com")
print(result["assessment"]["grade"], result["assessment"]["answer"]["text"])
for feature in result["assessment"]["features"]:
    print(feature["status"], feature["name"], "-", feature["what"])
```

## What it reports

* **A plain answer:** yes, partly or no for current clients, and a list of what a
  scan from outside cannot show (`assessment["answer"]`, `assessment["limits"]`).
* **Interception:** when a company proxy or antivirus program answers in place of
  the site, there is no grade and the answer is "Can't tell". It is recognised by
  a certificate without the public-log proof that every public certificate
  authority must provide. Use `--own-ca` for sites with an authority of their own.
* **Key exchange:** ML-KEM hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024`), pure ML-KEM, obsolete draft Kyber and classical groups,
  and which one the server picks by default. TLS 1.3 groups are read from
  HelloRetryRequests, so detection does not depend on your OpenSSL version.
* **Verified handshake:** when a server offers an ML-KEM group, qguard completes
  a real key exchange with it and decrypts the server's reply, so the result
  says whether post-quantum key exchange actually works, not just that it is
  advertised. Needs a `cryptography` version with ML-KEM; older ones skip this.
* **What current browsers get:** the group a browser ends up with, whether a
  browser-sized request survives arriving in two packets, and whether HTTP/3
  and the other IP addresses of the same name give the same protection.
* **Keys breakable without a quantum computer:** short DH and RSA keys, SHA-1
  signed certificates, static RSA key exchange, reused "ephemeral" keys, a
  missing TLS 1.3 downgrade marker.
* **Protocol versions** from SSL 3.0 to TLS 1.3, **cipher suites**, TLS 1.2
  curves and DH sizes.
* **Certificate:** key and signature algorithms (ML-DSA and SLH-DSA
  recognised), validity and trust.
* **SSH:** key exchange methods (`mlkem768x25519-sha256`,
  `sntrup761x25519-sha512`), host keys, ciphers, MACs. ML-KEM is verified with a
  real key exchange and the host key's signature. One connection, no login.
* **IKEv2:** ML-KEM as an additional key exchange (RFC 9370), post-quantum
  preshared keys (RFC 8784), accepted groups, weak options.
* **How to fix it:** when ML-KEM is missing, `assessment["advice"]` holds the
  setting that turns it on in nginx, Apache, HAProxy, Caddy, Postfix, Dovecot,
  OpenSSH or strongSwan. Each was tried on the real server. The groups follow
  [TLSRef](https://tlsref.org).
* **Crypto inventory:** `--cbom FILE`, or `qguard.cbom.cbom({"results": [result]})`, lists
  protocols, algorithms with their NIST quantum security level, and certificates
  as a CycloneDX bill of materials.
* A grade from A+ to F, findings, and a checklist of quantum-safe features with
  a plain-language note on what each one does.

## Safety limits

Targets must resolve to public addresses and use each protocol's standard
ports unless you pass `--allow-private` or `--any-port`. SSH and IKE scanning
is off until enabled with `--protocols`. `--denylist FILE` names hosts never
to scan. Only scan hosts you are entitled to test.

The web page with live scanning lives in the same repository and is written in
JavaScript; this package is the command line scanner and library.

## Licence

MIT. The ratings of weak SSH methods come from
[ssh-audit](https://github.com/jtesta/ssh-audit), also MIT; its notice is in
`qguard/sshratings.py`.
