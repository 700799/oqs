# Test report

What is tested in qguard, how, what each test proves, and what is not tested.
Written for someone who wants to check the claims rather than take them on trust.

Last full run: 2026-12-31, version 2.4.0, Node 22.23.5 and Python 3 with OpenSSL 3.5.9 and `cryptography` 50.0.1.

| Suite | File | Tests | Result | Time |
|---|---|---|---|---|
| JavaScript | `test/scanner.test.mjs` | 81 in 13 groups | 81 pass, 0 fail, 0 skipped | about 12 s |
| Python | `python/tests/test_qguard.py` | 73 in 11 classes | 73 pass, 0 fail, 0 skipped | about 18 s |
| Grader comparison | `tools/parity.py`, `tools/parity.mjs` | 20,000 random results and about 2,000 inventories | 0 differences | about 10 s |
| ML-KEM and ChaCha20-Poly1305 against Wycheproof | `tools/wycheproof.mjs` | 2,041 | 0 fail, 9 skipped (nonce sizes TLS does not use) | about 2 s plus the download |
| Inventories against the CycloneDX 1.6 schema | `tools/cbom_schema.py` | 500 of the random inventories | 0 invalid | about 10 s |
| Both scanners against OpenSSL 3.5 and OpenSSH 10 on public servers | `tools/public_sites.py`, run from GitHub's servers | 26 | 26 reached, 26 confirmed, 0 differences | about 2 min |

```sh
npm test                                              # JavaScript
cd python && python3 -m unittest discover -s tests -v # Python
python3 tools/parity.py 20000 | node tools/parity.mjs /tmp/inventories.json   # both graders and inventory writers
python3 tools/cbom_schema.py /tmp/inventories.json    # needs `pip install jsonschema`
node tools/wycheproof.mjs                             # downloads vectors pinned by commit and SHA-256
```

A further check, `notebooks/qguard_tour.ipynb`, runs all components together and is executed in CI;
it does contact one public host.

The two suites do not touch the internet; the Wycheproof and schema checks download pinned files. Everything that needs a server starts one on `127.0.0.1`.

## Contents

1. [The tests that matter most](#1-the-tests-that-matter-most)
2. [How the tests are built](#2-how-the-tests-are-built)
3. [JavaScript suite, test by test](#3-javascript-suite-test-by-test)
4. [Python suite, test by test](#4-python-suite-test-by-test)
5. [Checks done by hand](#5-checks-done-by-hand)
6. [What is not tested](#6-what-is-not-tested)
7. [Weak spots in the tests themselves](#7-weak-spots-in-the-tests-themselves)
8. [Which checks were considered, chosen and rejected](#8-which-checks-were-considered-chosen-and-rejected)

---

## 1. The tests that matter most

If you read only five tests, read these, in this order.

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

### 1.5 Most important test against false accusations: a lossy line

`loopback tls` › `does not blame the server for a lossy connection` (and `test_lossy_connection_is_not_blamed`)

Most checks added in 2.2 say that something is broken. On the internet a lost connection looks exactly like
a broken server, so a scanner that trusts one failure will accuse healthy servers. The test puts a proxy that
drops connections in front of a healthy server and requires the same report as without the proxy. The rule it
protects: a fault counts only after repeated failures plus a control connection that works.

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
| `faultyProxy` / `FaultyProxy` | TCP proxy in front of a healthy TLS server that does one thing differently: reads only the first packet, drops large requests, drops the first two, loses connections, damages the ML-KEM ciphertext, erases the downgrade marker, repeats an X25519 key, refuses web protocol names as Dovecot does, or has no certificate for the name as Go servers do | Real TLS behind it |
| `quicServer` / `FakeQUIC` | Decrypts the client's QUIC Initial packet and answers with a HelloRetryRequest for one group. Can demand address validation first, refuse, or stay silent | Fake: no handshake is completed |
| `sshServer` / `FakeSSH` | Sends a banner and `KEXINIT` with chosen algorithm lists, and completes `mlkem768x25519-sha256` with a signed reply. Can use a wrong secret or hang up | Real key exchange and signature; no encrypted session after it |
| `ikeServer` / `FakeIKE` | UDP responder with a fixed policy: picks a proposal, answers `INVALID_KE_PAYLOAD` when the key share is for another group, or `NO_PROPOSAL_CHOSEN`. With `guarded` it limits half-open connections as strongSwan does: cookies from the third, silence from the fifth. Written separately from the scanner's parser so the two check each other | Fake: no key exchange is performed |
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

`knows the registry` also covers the code points added in 2.2: `curveSM2MLKEM768`, SLH-DSA schemes, static ECDH and
CCM suites, Brainpool curves.

### 3.2 `ml-kem (FIPS 203)` (6 tests)

| Test | Checks | Why it matters |
|---|---|---|
| computes SHA-3 and SHAKE like the platform does | SHA3-256, SHA3-512, SHAKE256 (300 bytes out) and SHAKE128 squeezed in two pieces (3 + 400 bytes), for random inputs of 0, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169 and 500 bytes, against `node:crypto` | The lengths sit on both sides of each function's block size (72, 136, 168), where padding bugs live. ML-KEM is built entirely on these functions |
| matches the NIST key generation vectors | 9 vectors: seeds `d`, `z` to key pair | See 1.1 |
| matches the NIST encapsulation vectors | 6 vectors: public key and message `m` to ciphertext and secret | See 1.1 |
| matches the NIST decapsulation vectors, including rejected ciphertexts | 12 vectors, 6 of them invalid ciphertexts | See 1.1 |
| round-trips fresh keys and rejects tampering | For 512, 768, 1024: key and ciphertext sizes; decapsulation returns the encapsulated secret; one flipped bit gives a different secret; a short ciphertext throws `wrong length` | Covers the random-key path the vectors do not use |
| refuses keys that FIPS 203 calls invalid | A public key with a coefficient of 3329 or more, one of the wrong length, and a private key whose hash does not fit are refused | FIPS 203 section 7 requires these checks. Wycheproof found that they were missing |

### 3.3 `abuse guards` (5 tests)

| Test | Checks |
|---|---|
| accepts only public addresses | 4 public addresses accepted (including IPv4-mapped `::ffff:8.8.8.8`); 25 rejected: loopback, RFC 1918, link-local and metadata, carrier NAT, multicast, broadcast, benchmarking and documentation ranges, IPv6 unspecified, link-local, unique-local, multicast, mapped private, 6to4 and NAT64 wrapping private addresses, garbage, empty |
| refuses private targets | Full `scan()` of `127.0.0.1`, `localhost`, `[::1]`, `169.254.169.254`, `ssh://10.0.0.1` returns `refused: true` |
| matches the deny list with subdomains | `example.mil` blocks itself and `a.b.example.mil`, not `notexample.mil` |
| enforces command-line limits | Runs the real CLI: more targets than `--max-adhoc`; SSH and IKE without opt-in; non-standard port; a deny-listed host (exit code 2); `localhost` (1, or 0 with `--ignore-errors`); no target at all |
| explains results on the command line | A classical SSH server prints the reason, the problem and the OpenSSH setting; `--brief` one line; a good server one line; a bad grade exits with 0, a target that was never scanned with 1 |

### 3.4 `ssh` (8 tests)

| Test | Fake server | Expected |
|---|---|---|
| grades a modern server | OpenSSH 10.0 with `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `curve25519-sha256`, strict-kex marker | Kinds hybrid, hybrid, classical; marker not listed as an algorithm; strict kex true; grade A |
| flags classical and weak servers | Dropbear with group14-sha1, group1-sha1, `ssh-rsa`, `ssh-dss`, CBC and 3DES, HMAC-MD5 | Grade D, "Not quantum-safe", each cipher's weakness named |
| completes a real ML-KEM key exchange and checks the signature | Ed25519, ECDSA and RSA host keys; a wrong secret; a hang-up; a host key type that cannot be checked; RSA 1024 | Verified and grade A for the first three; "shared secrets differ", grade B, "Partly quantum-safe"; not testable is no penalty; the short RSA key gives B |
| puts a broken cipher above a post-quantum key exchange | `sntrup761` with RC4 | Grade F, "Insecure today" |
| looks at both directions | Weak cipher and MAC offered only from client to server | Both found |
| recognises weak methods under their Kerberos, numeric and vendor names | `gss-group1-sha1-...`, `gss-gex-sha1-...`, NIST curves by number, `@vendor` suffixes | Rated like the plain method |
| does not list extension signals as key exchange methods | `ext-info-s`, `kex-strict-...`, `kexguess2@matt.ucc.asn.au` | Not listed |
| handles SSH-1 and non-SSH services | `SSH-1.5-old`; an HTTP error line | Grade F; clean error "SSH probe failed" |

### 3.5 `ikev2` (4 tests)

| Test | Fake gateway | Expected |
|---|---|---|
| detects ML-KEM as an additional key exchange | Accepts curve25519 and modp2048, ML-KEM-768 as additional key exchange (RFC 9370), announces PPK | Both groups and ML-KEM-768 found; AES-GCM-256 negotiated; PPK and intermediate exchange true; 3DES not accepted; vendor "strongSwan"; grade A |
| gives a busy gateway its cookie back and leaves few connections half-open | `guarded`, all three ML-KEM levels and 3DES | Everything found with one cookie and four half-open connections |
| grades classical and weak gateways | (a) ecp256 + modp2048; (b) modp1024 with 3DES | (a) both groups found, which needs the `INVALID_KE_PAYLOAD` retry; grade C. (b) grade D. Groups 1 and 22 are found and weak |
| handles IKEv1, silence and platforms without UDP | Version byte 0x10; a socket that never answers; an adapter with `supportsUdp: false` | "IKEv1" grade D; "no IKEv2 answer"; "needs UDP" |

### 3.6 `web api` (10 tests)

Calls `webapi.handle` directly with a stub scanner that records which targets it was asked to scan.
Proof-of-work difficulty is lowered to 8 bits so the test can solve it.

| Test | Checks |
|---|---|
| describes itself | `GET` returns challenge, difficulty, enabled protocols, and a CAPTCHA that is a valid PNG of the declared size |
| scans, then serves from cache | A full ticket scans `https://Example.com/` as `example.com`. A second request with no ticket is served from cache; the scanner ran once |
| refuses bots | Missing `Origin`: 403. Foreign `Origin`: 403. No ticket: "Missing verification". Wrong nonce: "Verification failed". Challenge with one character changed: "Invalid" (signature check). A used challenge on a new target: "already used" |
| checks the CAPTCHA | Wrong answer: 403 with `captcha_failed`. Lower case with spaces accepted. One-hour-old token: expired. Token signed with another secret: rejected |
| applies the target policy | Disabled protocol; non-standard port; deny-listed host (403); unparseable target (400); 9000-character target (400); `PUT` (405); scanner reporting a private address; IKE on a platform without UDP |
| accepts each CAPTCHA image once, for one guess | A solved image with a new puzzle, and a second guess at the same image, are both refused |
| counts a whole IPv6 network as one visitor | Six addresses of one /64: the sixth is refused. Mapped IPv4 addresses count as IPv4 |
| shares a running scan and soon retries a failed one | Two visitors, one scan. A failure is kept for one minute, and a crash leaves nothing behind |
| refuses to run on Vercel without a secret | 503 with the name of the setting |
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
`pq_auth`; every feature has a name, an explanation and a detail; four of the five verdict strings
("Quantum-safe", "Quantum-safe key exchange", "Not quantum-safe", "Insecure today"); the
"handshake verified" finding and the "handshake failed" warning with status `partial`.
A mixed chain (ML-DSA leaf under an RSA intermediate) is `partial`, and the report names the
classical link and counts "1 of 2 certificate(s) sent are post-quantum".

### 3.8 `grading of what browsers really get` (8 tests)

Hand-built results again. Each test starts from a healthy server with grade A and changes one thing.

| Test | Checks |
|---|---|
| answers plainly, and says what it cannot see | Yes, partly and no, each with and without connections that can be broken today; "browsers" only when a website answered; a CDN is named |
| has nothing to say against a healthy server | Grade A and no warnings at all, so each later warning comes from the change |
| holds back a server that browsers do not reach with ML-KEM | Browsers get a classical group; a server with only `SecP384r1MLKEM1024`; browsers refused. A result that could not be measured costs nothing |
| reports requests that break in transit | `split` and `size` each give their own warning and grade B |
| does not call a server quantum-safe when its visitors are not | Five ways ML-KEM can be offered and not delivered: the verdict is "Partly quantum-safe" and the summary says why |
| compares HTTP/3 and other addresses with the main answer | A classical answer gives B. No answer over QUIC, or an unreachable address, costs nothing |
| notes a broken extra group, reused keys and a missing downgrade marker | Warnings without a grade change |
| does not give an A to keys that are breakable without a quantum computer | DH and RSA at 512, 1024 and 2048 bits; a short key in an intermediate; SHA-1 in a leaf (B) and in a root's own signature (does not count); static RSA only against static RSA as one option |

### 3.9 `chacha20-poly1305 and quic packets` (3 tests)

| Test | Checks |
|---|---|
| decrypts what the platform encrypts, and nothing else | Our ChaCha20-Poly1305 against OpenSSL at many lengths; a changed authentication tag is rejected |
| decodes the server packet of RFC 9001 appendix A.3 | The packet published in the standard decrypts to the expected ServerHello |
| asks a QUIC server for its group | ML-KEM, classical, address validation first, refusal, silence |

### 3.10 `cyclonedx inventory` (3 tests)

| Test | Checks |
|---|---|
| lists protocols, algorithms with their NIST level, and certificates | Levels for hybrids, pure ML-KEM, ML-DSA, AES and classical methods; draft Kyber has none; refused groups are absent; weak ciphers are marked |
| only refers to things it contains, once each | Every reference resolves, none is defined twice, a certificate shared by two services appears once |
| covers SSH and IKEv2 scans | From real scans of the fake servers |

### 3.11 `advice` (3 tests)

| Test | Checks |
|---|---|
| appears only when ML-KEM is missing | Missing, offered but not given to browsers, draft Kyber only: yes. Working, or refused for another reason: no |
| gives settings that fit the server | By recognised software, by mail protocol and port; none for a hosting service or untested software |
| covers SSH and IKEv2 | OpenSSH gets its setting, other SSH software only the text; IKEv1 is told to move first |

### 3.12 `loopback tls` (19 tests)

| Test | Server | Expected |
|---|---|---|
| scans a default server | Stock | See 1.3 |
| completes a real key exchange with every post-quantum group | One group each, TLS 1.3 only | See 1.2 |
| finds servers that break on a browser-sized ClientHello | Reads-once and drops-large proxies; also a TLS 1.2-only server; also with 40 connections and 40 ms of delay | `split` and `size`. With few connections the broken key exchange is still confirmed and nothing on the TLS 1.3 side is cut short |
| does not mistake a mail server or an unknown name for a broken one | Proxies that refuse web protocol names, or have no certificate for the name | The first is scanned like any other; the second says so and does not blame ML-KEM |
| judges the certificate of a server that does not speak HTTP | The same refusal, unknown CA | Trust is still checked |
| does not blame the server for a lossy connection | Lossy proxy; two failures, then recovery; an extra ML-KEM group that fails twice | Same report as without loss |
| finds a broken ML-KEM exchange, a missing downgrade marker and reused keys | One proxy fault each | Each gives its own finding |
| separates what browsers get from what the server supports | `SecP384r1MLKEM1024` with X25519; `MLKEM1024` only | ML-KEM supported and verified, browsers get X25519 or cannot connect |
| verifies a server that only speaks ChaCha20-Poly1305 | One cipher suite | Verified |
| repeats a lost web request, which also decides on trust | An untrusted certificate; the HTTPS request lost 0, 1 or 2 times | One loss changes nothing; two leave trust "not verified" |
| checks HTTP/3 and every other address | QUIC server without ML-KEM; three addresses, one classical and one unreachable; `Alt-Svc` naming another host or port 22 | Both mismatches found; the header cannot send the scanner elsewhere |
| scans a classical-only server | P-256 only | Only `secp256r1` in TLS 1.3 groups and TLS 1.2 curves; "Not quantum-safe"; certificate still fetched over a P-256 handshake |
| scans TLS 1.2-only and TLS 1.3-only servers | `maxVersion` 1.2; `minVersion` 1.3 | The missing version's section is `null`; 1.2-only is grade D with the certificate read from the unencrypted TLS 1.2 flight |
| finds broken ciphers on a legacy server, also under a connection cap | `ALL:@SECLEVEL=0`, TLS 1.0 to 1.2 | TLS 1.0, 1.1, 1.2 found; "Deprecated protocols"; grade F. Repeated with at most 40 connections (the Workers limit): still F, `ciphers_complete: false`, connection count at or below 40 |
| scans SMTP with STARTTLS | SMTP mode; `plain` mode | Protocol `starttls`, Postfix banner kept, no HTTP section; without STARTTLS a clear error |
| does not wait for ever for a server that drips bytes | One byte every 50 ms of a record that never ends | "timeout" |
| stops in time, and then gives no half answer | Time runs out before, during and after the key exchange part | Failure, failure, and a result that says its last checks are missing |
| asks a resolver with hiccups again | A temporary DNS error, then "no such name" | The first is asked again, the second is final |
| reports non-TLS services and closed ports | Plain TCP echo; then the same port closed | "No TLS handshake succeeded"; "TCP connection" error |

### 3.13 `interception` (3 tests)

| Test | Checks |
|---|---|
| tells a made-up certificate from one a public authority issued | Flagged: right name, unknown issuer, no public-log proof. Not flagged: proof in the certificate or the handshake, another name, self-signed, expired, `--own-ca`. A known inspection product is flagged even then |
| reads the proof from the handshake | A real `openssl s_server` that sends it in TLS 1.2 and in TLS 1.3, and one that does not |
| gives no grade when something else answered | A server whose certificate says it is from Zscaler: grade "?", "Can't tell", no advice, exit code 1 |

---

## 4. Python suite, test by test

`python/tests/test_qguard.py`. It mirrors the JavaScript suite; only differences are noted.

| Class | Tests | Notes |
|---|---|---|
| `QUICTests` (2) | `rfc9001_server_packet`, `group_over_quic` | Same as JavaScript |
| `BrowserViewTests` (10) | One per topic in 3.8, plus `certificate_problem` and `says_what_it_cannot_see` | Name, dates and self-signature are judged without OpenSSL |
| `ParsingTests` (7) | `parse_target`, `client_hello_shape`, `parse_hello_retry_request`, `parse_alert_and_garbage`, `registry`, `fingerprint` | Bad targets include shell-injection shapes (`a;rm -rf /`, `$(id).com`). The HelloRetryRequest is split across two TLS records to test reassembly. An alert, an HTTP reply and an empty reply are each classified |
| `InterceptionTests` (3) | `rule`, `proof_in_the_handshake`, `no_grade_when_something_else_answered` | Same as JavaScript |
| `AbuseGuardTests` (5) | `public_address`, `private_targets_refused`, `denylist`, `cli_limits`, `cli_explains_results` | `cli_limits` also checks that nothing is written when every target is refused |
| `SSHTests` (7) | `modern_server`, `classical_and_weak`, `real_key_exchange`, `both_directions`, `weak_methods_under_other_names`, `extension_signals_are_not_methods`, `ssh1_and_not_ssh` | Adds: RC4 (`arcfour`) gives F even with a post-quantum key exchange; classical-only modern server gives C |
| `InventoryTests` (2) | `tls_result`, `command_line_writes_ssh_inventory` | The second runs `--cbom` |
| `AdviceTests` (4) | `only_when_ml_kem_is_missing`, `settings_fit_the_server`, `same_groups_everywhere`, `ssh_and_ikev2` | Adds: every TLS setting names the same groups in the same order |
| `IKETests` (7) | `mlkem_gateway`, `gateway_that_wants_its_cookie_back`, `classical_gateway`, `weak_gateway`, `groups_from_untrusted_parameters`, `ikev1_and_silence`, `cli_requires_opt_in` | Same cases as JavaScript |
| `GradingTests` (6) | `grades`, `post_quantum_handshake_result`, `feature_checklist`, `mlkem_parameter_set`, `mixed_certificate_chain`, `verdicts` | Adds: draft Kyber only gives C; TLS 1.1 with classical only gives D; pure ML-KEM is `pq_kex` yes and `hybrid` no; a TLS 1.2 server with one non-forward-secret AES-128 suite is `forward_secrecy` partial and `sym256` no |
| `LoopbackTests` (20) | `default_server`, `post_quantum_handshake`, `large_hello_faults`, `mail_servers_and_unknown_names_are_not_blamed`, `certificate_of_a_server_that_does_not_speak_http`, `lossy_connection_is_not_blamed`, `one_failure_is_not_enough`, `certificate_is_judged_without_the_tls_library`, `lost_web_request_is_repeated`, `other_faults`, `http3_and_other_addresses`, `classical_only_server`, `tls12_only_server`, `tls13_only_server`, `legacy_server`, `smtp_starttls`, `smtp_without_starttls`, `not_tls`, `server_that_drips_bytes`, `closed_port` | See below |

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

These were run during development. They are not in the repository and do not run in CI, so
treat them as evidence from one day, not as a standing guarantee.

### For version 2.4.0

| Check | Result |
|---|---|
| 26 public servers from GitHub's servers: 22 websites, Gmail over IMAPS and SMTP, GitHub and GitLab over SSH, each also asked by OpenSSL 3.5.10 or OpenSSH 10.0 | Same key exchange in all 26, by both scanners. ML-KEM completed with 24. No certificate taken for intercepted. This check is in the repository and runs on pull requests that change it |
| The same check from the development machine, behind a gateway that inspects traffic | All four websites tried were flagged as intercepted, by both scanners. **2.3 and earlier graded the gateway as the site**: `github.com` got an A, while the real one gave a classical X25519 and a C |
| A real `openssl s_server` sending the public-log proof in the handshake | Both scanners read it, over TLS 1.2 and TLS 1.3 |
| 14 deliberate defects in the new code (7 per language) | All 14 caught |
| Page in Chromium, 320 to 1920 pixels wide: yes, no, can't tell, SSH, a failed scan, a result saved by 2.3, and a complete scan with CAPTCHA | No script errors, no sideways scrolling. A good result takes about one screen instead of six (computer) or nine (phone) |
| Attacks on our own web service | Found and fixed before release: a solved CAPTCHA image could be used for more scans and guessed at repeatedly; each address of one IPv6 network counted as a new visitor; a failed scan was repeated from the cache for 30 minutes; three simultaneous requests for a site ran three scans |
| A server that sends one byte now and then | Both scanners waited for more than 20 seconds without an end in sight. Now 6 seconds (JavaScript) and 20 (Python) with a one-second timeout |
| 13 deliberate defects in those fixes | All 13 caught |
| The moving picture on a phone-sized page with the processor slowed four times | A frame takes 2 to 5 ms (median), 15 ms at most in 95% of cases, about 20 frames a second. Nothing is drawn when it is out of sight, and it stands still for visitors who ask for less motion |

### For version 2.3.0

| Check | Result |
|---|---|
| nginx 1.28, Apache 2.4.66, HAProxy 3.2, Postfix 3.10, Dovecot 2.4 (Ubuntu 26.04, OpenSSL 3.5.5) and Caddy, each with a classical-only group list, with TLSRef's list and with no list | The classical list gives no ML-KEM, TLSRef's list does, on all six. Without a list all but Postfix give ML-KEM. Both scanners agree on all 18 |
| The same six, OpenSSH 10.2 and strongSwan 6.0.4 with exactly the settings `advice` prints | ML-KEM on all eight, verified by a completed exchange except on strongSwan |
| The nginx setting on OpenSSL 1.1.1 | nginx refuses the configuration, hence the warning in the advice |
| strongSwan 6.0.4 with ML-KEM: required, optional, and with a classical proposal beside it | Found **a bug in every version so far**: after three half-open connections strongSwan wants a cookie back, and the scanner sent it with a changed request, which does not count. ML-KEM then looked unsupported. Now 17 cookies in two scans, none refused |
| Dovecot, and Caddy asked for a name it has no certificate for | Found **two false warnings in 2.2**: "Current browsers cannot connect" on a healthy mail server, and ML-KEM blamed for a missing certificate |
| 392 SSH method names through both rating functions; ssh-audit's 8 recorded servers before and after | Same rating in both languages. Grades unchanged |
| Wycheproof against the ML-KEM code of 2.2 | 342 of 2,041 failed: invalid keys were accepted. No effect on scan results, since the scanner makes its own keys |
| 5 deliberately damaged inventories through `cbom_schema.py` | All 5 refused |
| 17 deliberate defects in the new code (10 JavaScript, 7 Python) | 15 caught at first; two tests added; now all 17 |
| Page in Chromium, 1100 and 390 pixels wide, light and dark | Advice and inventory download work, no script errors, no sideways scrolling |

### For version 2.2.0

| Check | Result |
|---|---|
| Lab of 34 local servers: OpenSSL 3.4, 3.5 and 4.1, Go, rustls, Java, GnuTLS, Caddy, nginx, real OpenSSH 9.6, 10.0 and 10.6, HTTP/3 servers, and 6 deliberately faulty ones | Every planted fault found, no warning about faults on the healthy ones |
| JavaScript against Python on all 34 | Every field equal except the wording of one TLS library error |
| Chromium against the scanner's "what browsers get" | Same group on 15 of 15 servers |
| Healthy servers behind random connection loss | No loss: 0 of 234 reports differ. 5% loss: 0 of 180 verdicts differ. 20% loss: 1 of 360 wrongly said the server breaks on split requests. Repeated on the final code with the web and trust checks: 0 of 72 and 0 of 120 |
| Real strongSwan 5.9.13 with five groups, three of them weak | Exactly those five listed, grade D. Version 2.1 would have missed three and given a C |
| 37 deliberate defects, one at a time, in copies of the code (24 JavaScript, 13 Python) | All 37 make a test fail, and unchanged copies pass. The first round missed 5 of 30, which led to new tests and to one real bug: a single lost web request hid an untrusted certificate |
| Connection cap of 40 on the lab, with 40 ms delay | At most 39 connections. The main ML-KEM group is always checked; the TLS 1.2 curve list can be partial |
| Page in Chromium with lab results, 1100 and 390 pixels wide | New rows shown, no script errors, no sideways scrolling |

### For earlier versions

The `github.com` results below describe the gateway in front of the development machine, not GitHub (see 2.4.0).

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
- **A product whose post-quantum handshake really fails.** The faults are made by our own proxy. No real
  product that advertises ML-KEM and then fails the exchange was available.
- **Faulty middleboxes.** The proxies imitate the failures described at tldr.fail. No real firewall with the
  problem was available.
- **A completed IKEv2 ML-KEM exchange.** A real strongSwan 6 negotiates it (section 5), but the scanner stops there.
- **SSH `mlkem768nistp256-sha256` against a real server.** It is implemented and checked only with our own code.
  `sntrup761` and `mlkem1024nistp384` are recognised but never completed.
- **A complete QUIC handshake.** The scanner reads which group the server picks and stops there.
- **STARTTLS other than SMTP.** IMAP, POP3 and the rest are implemented but have no test. Dovecot was scanned over
  its direct TLS port.
- **Post-quantum certificates from a public CA.** Real ML-DSA and SLH-DSA certificates made with OpenSSL were
  scanned in the lab, but none from a CA, and none in the automated tests.
- **Certificate trust on a trusted chain.** The two suites see only untrusted certificates. The trusted path runs
  in the public-site check.
- **Real sites with rare faults.** The 26 public servers are large and well run. None is of the kind that drops
  large requests or fails its ML-KEM exchange. No VPN gateway is among them.
- **Commercial inspection products.** One real gateway was recognised by its missing public-log proof. The list of
  product names was written from knowledge of the products; none was at hand. A wrong name there costs only the
  name in the message, unless `--own-ca` or an internal address rules out the general check.
- **Timing side channels.** The JavaScript ML-KEM is not constant-time. It handles only one-time
  keys that the scanner itself generates and discards, so there is no long-term secret to leak.
  It must not be reused as a general-purpose library.
- **Turnstile.** The optional Cloudflare Turnstile path is not tested; only the built-in CAPTCHA is.
- **Global rate limit and cache expiry.** The per-visitor limit is tested; the limit of 40 scans
  across all visitors and the 30-minute cache expiry are not.
- **Browser code.** `public/app.js` has no automated test; it was checked by hand in Chromium.
- **Python under random connection loss.** The soak in section 5 ran the JavaScript scanner. Python has the same
  repeat rules, tested only with the fixed loss patterns of the proxy.

---

## 7. Weak spots in the tests themselves

- The SSH, IKE and QUIC fixtures were written by the same author as the scanner. They are separate code,
  but a shared misreading of the protocol would pass. The outside evidence is the packet from RFC 9001 in the
  suite and the checks against real OpenSSH, strongSwan and HTTP/3 servers in section 5.
- The two graders are compared on random results, which shows that they agree, not that they are right.
- The JavaScript post-quantum group test skips any group the local TLS library cannot serve, and
  skips entirely if there are none. On a Node build with OpenSSL older than 3.5 it would pass
  while testing nothing. The Python test has the same property. Check for "skipped 0" in the output.
- The repository holds 27 of NIST's 180 ML-KEM cases. CI also runs Wycheproof's, but only when it can download them.
- Fake servers hide real behaviour. The IKEv2 cookie bug was invisible to every test until a real strongSwan with
  ML-KEM was scanned. The settings check of 2.3 runs by hand, not in CI.
- The command-line deny-list assertion in the JavaScript suite used to pass no matter what the
  program printed. It was found while writing this report and replaced with a real check
  (temporary deny file, exit code 2, message "on the deny list").
- The IKE fixtures are timing-sensitive in principle (UDP, one-second timeout). No flakiness was
  seen, but they are the likeliest to fail on a very slow machine.

---

## 8. Which checks were considered, chosen and rejected

### Other projects (version 2.3)

| Project | Used | Why, and what was left out |
|---|---|---|
| [ssh-audit](https://github.com/jtesta/ssh-audit) | Its ratings, generated into `src/ssh-ratings.js` and `python/qguard/sshratings.py` by `tools/ssh_ratings.py` | Found weak methods we rated as fine. Left out: ratings about trust or novelty, and SHA-1 or RIPEMD inside HMAC, which is not broken |
| [CycloneDX](https://github.com/CycloneDX/specification) | Format of the inventory | A standard others can read. Version 1.6 is the first that covers cryptography; it has no type for QUIC, so HTTP/3 is listed as "other" |
| [Wycheproof](https://github.com/C2SP/wycheproof) | Test vectors in CI | Found the missing key checks |
| [TLSRef](https://github.com/tlsref) | Its recommended groups | Its files are under MPL 2.0, so the settings are written here and none of its code or data is copied |
| [pqcscan](https://github.com/anvilsecure/pqcscan) | Nothing | Reading its source showed no TLS group that qguard lacks, and five that it lacks itself. It was not run |

### Checks

For version 2.2 the scanner was first compared with the truth: 26 real local servers whose settings were known,
and Chromium as the reference for what a browser gets. Every wrong or missing answer became a candidate. A
candidate was kept only if it:

1. changes an answer that was wrong or missing on a real server or a realistic fault,
2. is about the key exchange or the keys that protect it, not general website hygiene,
3. can be proven, by completing the exchange or by a control connection,
4. does not accuse healthy servers, also on a lossy line, and
5. is polite: few, valid requests that no server should mind.

### Chosen, most valuable first

| Check | What was wrong before |
|---|---|
| What a current browser gets | A server with only `SecP384r1MLKEM1024` was shown as post-quantum by default. Chromium gets X25519 from it |
| Browser-sized request, in one and in two pieces | Servers and firewalls that fail on it looked fine, though current browsers cannot connect |
| HTTP/3 group | A server gave Chromium X25519 over HTTP/3 and X25519MLKEM768 over TCP. Only the second was seen |
| Every ML-KEM group verified, also with ChaCha20-Poly1305 | Only one group was tried, and a server with only ChaCha20 could not be verified at all |
| Keys breakable without a quantum computer | 512-bit and 1024-bit DH, 1024-bit RSA certificates, SHA-1 signed certificates and static-RSA-only TLS 1.2 all got an A |
| SSH: completed ML-KEM exchange with signature check | "Offers ML-KEM" was taken on trust; weak algorithms in the client-to-server direction and 1024-bit RSA host keys were missed |
| Other addresses of the same name | IPv6 or a second node without ML-KEM went unnoticed |
| Repeat before blaming | One failed attempt was enough to call a handshake broken. In a trial, reporting after a single failure accused healthy servers in 15.5% of scans on a lossy line, against 1.8% after three |
| IKEv2 groups 1, 22, 23 and 24 | Weak groups on a real strongSwan gateway were not listed |
| Reused keys and the downgrade marker | Not checked. Warnings only, because neither breaks ML-KEM |
| More code points | SM2 hybrids, SLH-DSA schemes, Brainpool curves and static ECDH showed as unknown or were missed |

### Rejected

| Candidate | Why not |
|---|---|
| Sending malformed ML-KEM keys to servers (the FIPS 203 input check) | Looks like an attack, finds only a conformance bug, and every library tried refused them correctly |
| Offering ML-KEM without its key share | Tells nothing that the preference test does not already tell |
| Resumption without a new key exchange, 0-RTT | Depends on what the client chooses; browsers do a fresh exchange on resumption |
| Checking the TLS Finished message and certificate signature | Decrypting the server's reply already proves that both sides have the same secret |
| Looking for a second certificate | More connections for little: public CAs do not issue post-quantum certificates yet |
| Completing `sntrup761` | A second lattice implementation to maintain, for a method OpenSSH has already replaced |
| Completing `mlkem1024nistp384` in SSH | No server was available to test it against |
| Grading SHA-1 MACs in SSH and IKE integrity algorithms | HMAC-SHA-1 is not broken in this use, and it does not decide quantum safety |
| Certificate revocation, transparency, lifetime | Not about quantum safety |
