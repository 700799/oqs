# Test report

What is tested in qguard, how, what each test proves, and what is not tested.
Written for someone who wants to check the claims rather than take them on trust.

Last full run: 2026-12-11, Node 22.23.5 and Python 3 with OpenSSL 3.5.9 and `cryptography` 50.0.1.

| Suite | File | Tests | Result | Time |
|---|---|---|---|---|
| JavaScript | `test/scanner.test.mjs` | 37 in 8 groups | 37 pass, 0 fail, 0 skipped | about 6 s |
| Python | `python/tests/test_qguard.py` | 34 in 6 classes | 34 pass, 0 fail, 0 skipped | about 13 s |

```sh
npm test                                              # JavaScript
cd python && python3 -m unittest discover -s tests -v # Python
```

A third check, `notebooks/qguard_tour.ipynb`, runs all components together and is executed in CI;
it does contact one public host.

Neither suite touches the internet. Everything that needs a server starts one on `127.0.0.1`.

## Contents

1. [The tests that matter most](#1-the-tests-that-matter-most)
2. [How the tests are built](#2-how-the-tests-are-built)
3. [JavaScript suite, test by test](#3-javascript-suite-test-by-test)
4. [Python suite, test by test](#4-python-suite-test-by-test)
5. [Checks done by hand](#5-checks-done-by-hand)
6. [What is not tested](#6-what-is-not-tested)
7. [Weak spots in the tests themselves](#7-weak-spots-in-the-tests-themselves)

---

## 1. The tests that matter most

If you read only four tests, read these, in this order.

### 1.1 Most important unit test: NIST decapsulation vectors

`ml-kem (FIPS 203)` › `matches the NIST decapsulation vectors, including rejected ciphertexts`
(`test/scanner.test.mjs`, with its two siblings for key generation and encapsulation)

The JavaScript side contains its own ML-KEM (`src/mlkem.js`) and its own SHA-3 (`src/sha3.js`),
because neither Node 22 nor Cloudflare Workers provides them. Hand-written lattice code is the
single part of this project most likely to be subtly wrong, and a wrong implementation can still
round-trip with itself. Only known answers from the standard's authors catch that.

The test feeds NIST's published inputs to the code and requires byte-identical outputs:

| Operation | Vectors in the repo | What is compared |
|---|---|---|
| Key generation | 9 (3 per parameter set) | SHA-256 of public key and of private key |
| Encapsulation | 6 (2 per parameter set) | shared secret, SHA-256 of ciphertext |
| Decapsulation | 12 (4 per parameter set) | shared secret |

Six of the twelve decapsulation vectors are ciphertexts that are deliberately invalid. The standard
requires the code to return a specific pseudo-random secret for those instead of an error
("implicit rejection"). An implementation that skips the re-encryption check passes every
round-trip test and fails exactly these six.

The vectors in `test/vectors/mlkem-acvp.json` are a subset of NIST's ACVP-Server files
(`ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`). The full files were also run once by
hand: all 180 cases passed (see section 5).

### 1.2 Most important feature test: a real key exchange with every post-quantum group

`loopback tls` › `completes a real key exchange with every post-quantum group`

This is the test behind the scanner's central claim, "post-quantum handshake verified".
For each of the six ML-KEM groups it starts a real TLS 1.3 server (Node's `tls`, which is
OpenSSL 3.5) pinned to that one group, then has qguard's own handshake code:

1. generate an ML-KEM key pair (and an X25519 or P-256/P-384 pair for hybrids),
2. send it in a ClientHello,
3. decapsulate the server's ciphertext,
4. derive the TLS 1.3 handshake keys,
5. decrypt the server's encrypted flight and read the certificate out of it.

Step 5 only works if both sides derived the same secret. So it proves the lattice math, the hybrid
byte order (ML-KEM first for X25519MLKEM768, curve first for the two SecP groups), the key
schedule and the record decryption all agree with an independent implementation.

Groups covered: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024.

The test then checks the negative: a server limited to P-256 refuses the ML-KEM offer, and a full
scan of that server reports `pq_handshake: null`, not a false "verified".

### 1.3 Most important end-to-end test: scanning a default server

`loopback tls` › `scans a default server` (and `test_default_server` in Python)

One scan of a stock TLS server, asserting on nearly every section of the report at once:
protocol versions, TLS 1.3 groups and ciphers, TLS 1.2 ciphers and curves, the certificate, trust,
the HTTP fingerprint, the verified post-quantum handshake, and the final grade (B, because the
test certificate is self-signed). If this passes, the whole pipeline from socket to grade works.

### 1.4 Most important safety test: public addresses only

`abuse guards` › `accepts only public addresses` and `refuses private targets`

A public scanner that can be pointed at `127.0.0.1`, `10.x` or the cloud metadata address
`169.254.169.254` is a tool for attacking whoever hosts it. These two tests list 25 non-public
address forms that must be rejected, including the disguised ones (`::ffff:10.0.0.1`, 6to4
`2002:0a00:0001::1`, NAT64 `64:ff9b::a00:1`), and confirm that a scan of such a target stops with
`refused: true` before any probe is sent.

### Ranking of the rest

| Rank | Area | Why |
|---|---|---|
| 5 | `web api` › `refuses bots`, `rate limits each visitor` | The controls that keep the hosted page from being used as a bulk scanner |
| 6 | `grading` › `assigns grades` | The grade is what most people read; one wrong rule misleads every user |
| 7 | `loopback tls` › `finds broken ciphers on a legacy server, also under a connection cap` | Guards against a silent miss of the worst findings on Cloudflare's connection limit |
| 8 | SSH and IKEv2 groups | Smaller audiences, and tested only against fake servers |
| 9 | `parsing` group | Cheap, fast, and failures here would show up in the loopback tests anyway |

---

## 2. How the tests are built

### Kinds of test

| Kind | What it does | Where |
|---|---|---|
| Unit | Calls one function with fixed input | `parsing`, `ml-kem`, `abuse guards`, `grading`, CAPTCHA checks |
| Known-answer | Compares with published or platform reference output | NIST vectors, SHA-3 against `node:crypto` |
| Loopback integration | Starts a real or fake server on 127.0.0.1 and runs a full scan | `loopback tls`, `ssh`, `ikev2` |
| API | Calls the web handler directly with a stub scanner | `web api` |
| Command line | Runs `bin/qguard.mjs` or `qguard.__main__.main` | `enforces command-line limits`, `test_cli_*` |

### Fixtures

JavaScript fixtures are in `test/helpers.mjs`; Python fixtures are at the top of the test file.

| Fixture | What it is | Real or fake |
|---|---|---|
| `makeCert` / `make_cert` | Self-signed ECDSA P-256 certificate for `localhost`, built at test time | Real certificate |
| `tlsServer` / `LoopbackServer` | TLS server from the platform's TLS library, answering HTTP with `Server: nginx` and an HTTP/3 `Alt-Svc` header. Options narrow versions, ciphers and groups. An SMTP mode speaks a Postfix-style greeting and STARTTLS first; a `plain` mode omits STARTTLS | Real TLS (OpenSSL) |
| `sshServer` / `FakeSSH` | Sends a banner and one `KEXINIT` packet with chosen algorithm lists | Fake: no key exchange is performed |
| `ikeServer` / `FakeIKE` | UDP responder with a fixed policy: picks a proposal, answers `INVALID_KE_PAYLOAD` when the key share is for another group, or `NO_PROPOSAL_CHOSEN`. Written separately from the scanner's parser so the two check each other | Fake: no key exchange is performed |
| `fake(...)` / `fake_result(...)` | Builds a scan result by hand for the grading tests | No network |

Loopback scans pass `allowPrivate: true`. That switch exists only for tests and the command
line; the web API never sets it.

### Two implementations as a cross-check

The scanner exists twice: JavaScript (`src/`) and Python (`python/qguard/`). They share the
design but no code. The Python side uses the `cryptography` library's ML-KEM; the JavaScript side
uses its own. Both complete handshakes against the same OpenSSL, so a mistake in one
implementation's reading of the standard would show up as a disagreement.

---

## 3. JavaScript suite, test by test

`test/scanner.test.mjs`. Names are exactly as `npm test` prints them.

### 3.1 `parsing` (6 tests)

| Test | Checks | Why it matters |
|---|---|---|
| parses targets | URLs, bare hosts, trailing dot, IPv6 in brackets, scheme to protocol and default port (`ssh://` 22, `submission://` 587), international names to punycode. Round-trip through `targetKey`. Eight malformed inputs must throw: empty, embedded space, `gopher://`, port 99999, `-bad-.com`, `a..b`, `[::zz]`, `constructor://x` | Everything a visitor types goes through this. `constructor://x` guards against treating an object's built-in property as a scheme |
| builds a well-formed ClientHello | Parses the bytes back: record and handshake lengths, 32-byte session id, cipher list, `supported_groups` = `11ec 001d`, `key_share` present but empty, `supported_versions` = TLS 1.3, SNI and signature algorithms present. SSL 3.0 hello has no extensions. An IP address target gets no SNI | The empty `key_share` is the trick that makes a server reveal its preferred group. A malformed hello would make every server look unsupported |
| parses a HelloRetryRequest | Hand-built reply with the fixed HRR random; expects TLS 1.3, cipher `0x1302`, `hrr` true, group `0x11ec` | This reply is how group support is detected without doing a key exchange |
| knows the registry | Names and kinds for X25519MLKEM768 (hybrid), x25519 (classical), `0x6399` (draft Kyber), unknown codes; cipher `0xc030` properties; 3DES marked weak; ML-DSA OID recognised, RSA OID not | Draft Kyber must not count as standard ML-KEM |
| fingerprints the serving stack | Cloudflare, nginx plus Varnish, empty headers | Cosmetic |
| describes certificates | Own DER parser on a real certificate: subject, self-signed, key type and size, SANs, SHA-256 fingerprint, not post-quantum. Name matching including one-level wildcards | The parser is hand-written (Workers has no X.509 API) |

### 3.2 `ml-kem (FIPS 203)` (5 tests)

| Test | Checks | Why it matters |
|---|---|---|
| computes SHA-3 and SHAKE like the platform does | SHA3-256, SHA3-512, SHAKE256 (300 bytes out) and SHAKE128 squeezed in two pieces (3 + 400 bytes), for random inputs of 0, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169 and 500 bytes, against `node:crypto` | The lengths sit on both sides of each function's block size (72, 136, 168), where padding bugs live. ML-KEM is built entirely on these functions |
| matches the NIST key generation vectors | 9 vectors: seeds `d`, `z` to key pair | See 1.1 |
| matches the NIST encapsulation vectors | 6 vectors: public key and message `m` to ciphertext and secret | See 1.1 |
| matches the NIST decapsulation vectors, including rejected ciphertexts | 12 vectors, 6 of them invalid ciphertexts | See 1.1 |
| round-trips fresh keys and rejects tampering | For 512, 768, 1024: key and ciphertext sizes; decapsulation returns the encapsulated secret; one flipped bit gives a different secret; a short ciphertext throws `wrong length` | Covers the random-key path the vectors do not use |

### 3.3 `abuse guards` (4 tests)

| Test | Checks |
|---|---|
| accepts only public addresses | 4 public addresses accepted (including IPv4-mapped `::ffff:8.8.8.8`); 25 rejected: loopback, RFC 1918, link-local and metadata, carrier NAT, multicast, broadcast, benchmarking and documentation ranges, IPv6 unspecified, link-local, unique-local, multicast, mapped private, 6to4 and NAT64 wrapping private addresses, garbage, empty |
| refuses private targets | Full `scan()` of `127.0.0.1`, `localhost`, `[::1]`, `169.254.169.254`, `ssh://10.0.0.1` returns `refused: true` |
| matches the deny list with subdomains | `example.mil` blocks itself and `a.b.example.mil`, not `notexample.mil` |
| enforces command-line limits | Runs the real CLI: more targets than `--max-adhoc`; SSH and IKE without opt-in; non-standard port; a deny-listed host (exit code 2); `localhost` |

### 3.4 `ssh` (3 tests)

| Test | Fake server | Expected |
|---|---|---|
| grades a modern server | OpenSSH 10.0 with `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `curve25519-sha256`, strict-kex marker | Kinds hybrid, hybrid, classical; marker not listed as an algorithm; strict kex true; grade A |
| flags classical and weak servers | Dropbear with group14-sha1, group1-sha1, `ssh-rsa`, `ssh-dss`, CBC and 3DES, HMAC-MD5 | Grade D, "Not quantum-safe", each cipher's weakness named |
| handles SSH-1 and non-SSH services | `SSH-1.5-old`; an HTTP error line | Grade F; clean error "SSH probe failed" |

### 3.5 `ikev2` (3 tests)

| Test | Fake gateway | Expected |
|---|---|---|
| detects ML-KEM as an additional key exchange | Accepts curve25519 and modp2048, ML-KEM-768 as additional key exchange (RFC 9370), announces PPK | Both groups and ML-KEM-768 found; AES-GCM-256 negotiated; PPK and intermediate exchange true; 3DES not accepted; vendor "strongSwan"; grade A |
| grades classical and weak gateways | (a) ecp256 + modp2048; (b) modp1024 with 3DES | (a) both groups found, which needs the `INVALID_KE_PAYLOAD` retry; grade C. (b) grade D |
| handles IKEv1, silence and platforms without UDP | Version byte 0x10; a socket that never answers; an adapter with `supportsUdp: false` | "IKEv1" grade D; "no IKEv2 answer"; "needs UDP" |

### 3.6 `web api` (6 tests)

Calls `webapi.handle` directly with a stub scanner that records which targets it was asked to scan.
Proof-of-work difficulty is lowered to 8 bits so the test can solve it.

| Test | Checks |
|---|---|
| describes itself | `GET` returns challenge, difficulty, enabled protocols, and a CAPTCHA that is a valid PNG of the declared size |
| scans, then serves from cache | A full ticket scans `https://Example.com/` as `example.com`. A second request with no ticket is served from cache; the scanner ran once |
| refuses bots | Missing `Origin`: 403. Foreign `Origin`: 403. No ticket: "Missing verification". Wrong nonce: "Verification failed". Challenge with one character changed: "Invalid" (signature check). A used challenge on a new target: "already used" |
| checks the CAPTCHA | Wrong answer: 403 with `captcha_failed`. Lower case with spaces accepted. One-hour-old token: expired. Token signed with another secret: rejected |
| applies the target policy | Disabled protocol; non-standard port; deny-listed host (403); unparseable target (400); 9000-character target (400); `PUT` (405); scanner reporting a private address; IKE on a platform without UDP |
| rate limits each visitor | Seven requests from one address: five handled, the sixth and seventh get 429 |

### 3.7 `grading` (3 tests)

Results are built by hand, so these run without a network.

`assigns grades`:

| Input | Grade |
|---|---|
| Hybrid ML-KEM preferred, post-quantum certificate | A+ |
| Hybrid ML-KEM preferred | A |
| Same, chain not verified on this platform (`trusted: null`) | A |
| Same, certificate not trusted | B |
| Same, post-quantum handshake attempted and failed | B |
| Same, post-quantum handshake could not be tested | A |
| Same, TLS 1.0 still on | B |
| ML-KEM offered but classical preferred | B |
| Classical only | C |
| TLS 1.2 only | D |
| NULL cipher accepted | F |
| SSL 3.0 on | F |

`weighs the ML-KEM parameter set`:

| Input | Grade | `mlkem_level` | `cnsa2` |
|---|---|---|---|
| ML-KEM-512 only | B, warning "Only ML-KEM-512 is offered" | partial | no |
| ML-KEM-512 preferred, 768 also offered | B, warning "Server prefers ML-KEM-512" | partial | no |
| X25519MLKEM768 preferred | A | yes | no |
| ML-KEM-1024 offered, 768 preferred | A | yes | partial |
| SecP384r1MLKEM1024 preferred, AES-256 with SHA-384 | A | yes | yes |
| Pure MLKEM1024 only | A, noted as "Pure ML-KEM only, no hybrid" | yes | yes |
| Classical only | C | no | no |

`builds the feature checklist and verdicts`: status of `pq_kex`, `hybrid`, `pq_default`, `tls13`,
`pq_auth`; every feature has a name, an explanation and a detail; the four verdict strings
("Quantum-safe", "Quantum-safe key exchange", "Not quantum-safe", "Insecure today"); the
"handshake verified" finding and the "handshake failed" warning with status `partial`.
A mixed chain (ML-DSA leaf under an RSA intermediate) is `partial`, and the report names the
classical link and counts "1 of 2 certificate(s) sent are post-quantum".

### 3.8 `loopback tls` (8 tests)

| Test | Server | Expected |
|---|---|---|
| scans a default server | Stock | See 1.3 |
| completes a real key exchange with every post-quantum group | One group each, TLS 1.3 only | See 1.2 |
| scans a classical-only server | P-256 only | Only `secp256r1` in TLS 1.3 groups and TLS 1.2 curves; "Not quantum-safe"; certificate still fetched over a P-256 handshake |
| scans TLS 1.2-only and TLS 1.3-only servers | `maxVersion` 1.2; `minVersion` 1.3 | The missing version's section is `null`; 1.2-only is grade D with the certificate read from the unencrypted TLS 1.2 flight |
| finds broken ciphers on a legacy server, also under a connection cap | `ALL:@SECLEVEL=0`, TLS 1.0 to 1.2 | TLS 1.0, 1.1, 1.2 found; "Deprecated protocols"; grade F. Repeated with at most 40 connections (the Workers limit): still F, `ciphers_complete: false`, connection count at or below 40 |
| scans SMTP with STARTTLS | SMTP mode; `plain` mode | Protocol `starttls`, Postfix banner kept, no HTTP section; without STARTTLS a clear error |
| reports non-TLS services and closed ports | Plain TCP echo; then the same port closed | "No TLS handshake succeeded"; "TCP connection" error |

---

## 4. Python suite, test by test

`python/tests/test_qguard.py`. It mirrors the JavaScript suite; only differences are noted.

| Class | Tests | Notes |
|---|---|---|
| `ParsingTests` (6) | `parse_target`, `client_hello_shape`, `parse_hello_retry_request`, `parse_alert_and_garbage`, `registry`, `fingerprint` | Bad targets include shell-injection shapes (`a;rm -rf /`, `$(id).com`). The HelloRetryRequest is split across two TLS records to test reassembly. An alert, an HTTP reply and an empty reply are each classified |
| `AbuseGuardTests` (4) | `public_address`, `private_targets_refused`, `denylist`, `cli_limits` | `cli_limits` also checks that nothing is written when every target is refused |
| `SSHTests` (3) | `modern_server`, `classical_and_weak`, `ssh1_and_not_ssh` | Adds: RC4 (`arcfour`) gives F even with a post-quantum key exchange; classical-only modern server gives C |
| `IKETests` (5) | `mlkem_gateway`, `classical_gateway`, `weak_gateway`, `ikev1_and_silence`, `cli_requires_opt_in` | Same cases as JavaScript |
| `GradingTests` (6) | `grades`, `post_quantum_handshake_result`, `feature_checklist`, `mlkem_parameter_set`, `mixed_certificate_chain`, `verdicts` | Adds: draft Kyber only gives C; TLS 1.1 with classical only gives D; pure ML-KEM is `pq_kex` yes and `hybrid` no; a TLS 1.2 server with one non-forward-secret AES-128 suite is `forward_secrecy` partial and `sym256` no |
| `LoopbackTests` (10) | `default_server`, `post_quantum_handshake`, `classical_only_server`, `tls12_only_server`, `tls13_only_server`, `legacy_server`, `smtp_starttls`, `smtp_without_starttls`, `not_tls`, `closed_port` | See below |

Differences that matter:

- **No ML-KEM vectors.** Python does not implement ML-KEM; it calls the `cryptography` library,
  which is tested by its own project.
- **One post-quantum group, not six.** Python's `ssl` module cannot pin a server to an ML-KEM
  group, so `test_post_quantum_handshake` covers X25519MLKEM768 only, plus the refusal by a P-256
  server. Four more groups were checked by hand (section 5). MLKEM512 is not supported by the
  Python side at all, because the library does not provide it.
- **No web API tests.** The web API exists only in JavaScript.
- `test_post_quantum_handshake` is skipped on a system whose OpenSSL is older than 3.5 or whose
  `cryptography` lacks ML-KEM. It was not skipped in the run reported above.

---

## 5. Checks done by hand

These were run once during development. They are not in the repository and do not run in CI, so
treat them as evidence from one day, not as a standing guarantee.

| Check | Result |
|---|---|
| Full NIST ACVP files for ML-KEM: 75 key generation, 75 encapsulation, 30 decapsulation cases (15 of them rejected ciphertexts) | 180 of 180 passed |
| SHA-3 and SHAKE against `node:crypto` over many random inputs | 0 mismatches |
| JavaScript handshake against Node/OpenSSL 3.5 servers, one per group | 6 of 6 groups completed |
| Python handshake against the same Node servers | 5 of 5 groups completed (no MLKEM512) |
| Both scanners against `github.com` | X25519MLKEM768 handshake verified in both; grade A in both; the other five groups refused with `handshake_failure`, as expected for that site |
| JavaScript and Python output compared field by field on 5 TLS configurations, SMTP with and without STARTTLS, a non-TLS port, 3 fake SSH servers and 4 fake IKE gateways | Same grades and findings. One real difference found: the old Python code missed `x25519` among TLS 1.2 curves; Python was fixed |
| Grading logic: 54 hand-built results through both `assess` implementations | Identical output |
| Real OpenSSH server on port 2222 | Both scanners: grade A, `sntrup761` detected |
| Real strongSwan gateway | First scan correct (ecp384, modp2048, modp1024, 3DES). A second scan within about 20 seconds got a throttled, incomplete answer |
| Connection cap of 40 | Legacy server: grade F with 22 connections. Default server: 30. `github.com`: 23 |
| CPU time per request in the Workers runtime | CAPTCHA request about 5 to 6 ms; scan about 37 ms |
| Browser, headless Chromium, against the Node server | Form, proof of work, CAPTCHA and report worked; `github.com` shown as A |
| Browser against the Worker in local `workerd` (`wrangler dev`) | Scan of a local TLS server shown as B with "Post-quantum handshake verified with X25519MLKEM768" |
| Python package | Wheel and source archive built; installed in a clean virtual environment; `qguard github.com` ran |

---

## 6. What is not tested

- **No real deployment.** Nothing has run on Vercel, Cloudflare or GitLab Pages. The Worker was
  exercised only in the local runtime. The measured 37 ms of CPU per scan is above the 10 ms of
  Cloudflare's free plan.
- **A server whose post-quantum handshake really fails.** The grade cap for `verified: false` is
  tested only with hand-built results. No real server that advertises ML-KEM and then fails the
  exchange was available.
- **IKEv2 with real ML-KEM.** The fake gateway only announces it. The one real gateway tested
  (strongSwan) had classical groups only.
- **SSH key exchange.** The scanner reads what an SSH server offers; it does not perform the
  exchange, so "offers ML-KEM" is not verified the way it is for TLS.
- **STARTTLS other than SMTP.** IMAP, POP3 and the rest are implemented but have no test.
- **Post-quantum certificates.** ML-DSA detection is tested by OID lookup and hand-built results.
  No real ML-DSA certificate was parsed.
- **Certificate trust on a trusted chain.** The automated tests see only a self-signed
  certificate. The trusted path was seen once, by hand, on `github.com`.
- **Many real sites.** Only `github.com` was scanned over the internet, and that through this
  environment's outbound proxy.
- **Timing side channels.** The JavaScript ML-KEM is not constant-time. It handles only one-time
  keys that the scanner itself generates and discards, so there is no long-term secret to leak.
  It must not be reused as a general-purpose library.
- **Turnstile.** The optional Cloudflare Turnstile path is not tested; only the built-in CAPTCHA is.
- **Global rate limit and cache expiry.** The per-visitor limit is tested; the limit of 40 scans
  across all visitors and the 30-minute cache expiry are not.
- **Browser code.** `public/app.js` has no automated test; it was checked by hand in Chromium.
- **CI on GitHub.** `.gitlab-ci.yml` runs both suites on GitLab. There is no GitHub Actions
  workflow, so pull requests on GitHub are not tested automatically.

---

## 7. Weak spots in the tests themselves

- The SSH and IKE fixtures were written by the same author as the scanner. They are separate code,
  but a shared misreading of the protocol would pass. The checks against real OpenSSH and
  strongSwan in section 5 are the only outside evidence.
- The JavaScript post-quantum group test skips any group the local TLS library cannot serve, and
  skips entirely if there are none. On a Node build with OpenSSL older than 3.5 it would pass
  while testing nothing. The Python test has the same property. Check for "skipped 0" in the output.
- The repository holds 27 of NIST's 180 ML-KEM cases. The full set passed once by hand; a later
  regression in a case outside the 27 would not be caught.
- The command-line deny-list assertion in the JavaScript suite used to pass no matter what the
  program printed. It was found while writing this report and replaced with a real check
  (temporary deny file, exit code 2, message "on the deny list").
- The IKE fixtures are timing-sensitive in principle (UDP, one-second timeout). No flakiness was
  seen, but they are the likeliest to fail on a very slow machine.
