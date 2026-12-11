// Turn raw scan facts into a grade, a verdict and human-readable findings.
//
// Grading scale (documented in README.md and on the site):
//
//   A+  Post-quantum key exchange negotiated by default AND a post-quantum
//       (or composite) certificate chain, with no legacy protocol baggage.
//   A   Post-quantum key exchange negotiated by default with modern clients;
//       only TLS 1.2+ and no broken ciphers.
//   B   Post-quantum key exchange is available, but something undermines it:
//       legacy protocols/ciphers still enabled, an untrusted certificate, or
//       the server only picks the PQ group when the client insists.
//   C   No post-quantum key exchange (or only obsolete draft Kyber), but an
//       otherwise modern TLS 1.3 configuration.
//   D   No post-quantum key exchange and a dated configuration (no TLS 1.3,
//       TLS 1.0/1.1 enabled, weak ciphers, or no forward secrecy).
//   F   Broken today, quantum computer or not: SSL 3.0, no TLS 1.2+, or
//       NULL/export/anonymous cipher suites.
//
// Output is kept identical (keys, key order, strings) to scanner/assess.py.

const GOOD = 'good', INFO = 'info', WARN = 'warn', BAD = 'bad';
const YES = 'yes', NO = 'no', PARTIAL = 'partial', UNKNOWN = 'unknown';
const ORDER = { [BAD]: 0, [WARN]: 1, [GOOD]: 2, [INFO]: 3 };
const PQ_KINDS = ['pq-hybrid', 'pq'];

const finding = (severity, area, title, detail) => ({ severity, area, title, detail });
const isPq = (x) => PQ_KINDS.includes(x.kind);
const names = (xs) => xs.map((x) => x.name).join(', ');
const bySeverity = (findings) => findings.sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
/** Python's `"%s" % value` for the JSON types that can turn up in a scan result. */
const str = (v) => (v == null ? 'None' : v === true ? 'True' : v === false ? 'False' : String(v));
/** Python truthiness of a `dict.get(...)` result that may be an (empty) object. */
const nonEmpty = (o) => Boolean(o) && Object.keys(o).length > 0;
const readableChain = (result) => ((result.certificate || {}).chain ?? []).filter((c) => !('error' in c));

/** Whole days until an ISO timestamp, floored like Python's `timedelta.days`; null if unusable. */
function daysUntil(iso) {
  if (typeof iso !== 'string' || !/(?:Z|[+-]\d\d(?::?\d\d){0,2})$/i.test(iso.slice(10))) return null;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : Math.floor((ms - Date.now()) / 86_400_000);
}

export function assess(result) {
  const findings = [];
  const add = (...args) => findings.push(finding(...args));
  const protocols = Object.fromEntries((result.protocols ?? []).map((p) => [p.id, p.supported]));
  const tls13 = result.tls13 || {};
  const tls12 = result.tls12 || {};
  const groups = (tls13.groups ?? []).filter((g) => g.supported);
  const pqGroups = groups.filter(isPq);
  const draftGroups = groups.filter((g) => g.kind === 'pq-draft');
  const defaultGroup = tls13.selected_pq_first ?? null;
  const defaultPq = PQ_KINDS.includes(tls13.selected_pq_first_kind);
  const pqHandshake = tls13.pq_handshake || {};
  const best = Math.max(0, ...pqGroups.map((g) => mlkemLevel(g.name)));
  // ML-KEM-512 as the only or the preferred parameter set holds the grade back.
  const lowLevel = best === 512 || (defaultPq && mlkemLevel(defaultGroup) === 512);

  // ---------------- key exchange ----------------
  let kex;
  if (pqGroups.length) {
    kex = 'pq';
    add(GOOD, 'Key exchange', 'Post-quantum key exchange supported',
      `TLS 1.3 groups offering ML-KEM (FIPS 203): ${names(pqGroups)}.`);
    if (defaultPq) {
      add(GOOD, 'Key exchange', `Modern clients get ${str(defaultGroup)}`,
        'When a client lists post-quantum groups first (as current Chrome, Firefox, ' +
        `Edge and Safari do), the server selects ${str(defaultGroup)}. Traffic recorded today cannot be ` +
        'decrypted later by a quantum computer.');
    } else {
      add(WARN, 'Key exchange', 'Server prefers a classical group',
        `ML-KEM is supported, but the server chose ${str(defaultGroup || 'a classical group')} even when post-quantum groups ` +
        'were listed first.');
    }
    if (tls13.pq_enforced) {
      add(GOOD, 'Key exchange', 'Server enforces post-quantum preference',
        `Even when the client ranks classical groups first, the server picks ${str(tls13.selected_classical_first)}.`);
    } else if (defaultPq) {
      add(INFO, 'Key exchange', "Group choice follows the client's order",
        `A client that lists classical groups first gets ${str(tls13.selected_classical_first)}. Fine for browsers, ` +
        'which rank ML-KEM hybrids first.');
    }
    if (pqGroups.every((g) => g.kind === 'pq')) {
      add(INFO, 'Key exchange', 'Pure ML-KEM only, no hybrid',
        'Hybrids keep a classical safety net in case ML-KEM is ever weakened; ' +
        'most guidance (IETF, BSI, ANSSI) currently recommends hybrids.');
    }
    if (best === 512) {
      add(WARN, 'Key exchange', 'Only ML-KEM-512 is offered',
        'ML-KEM-512 is NIST security category 1, the thinnest margin of the three parameter sets. ' +
        'NIST recommends ML-KEM-768 as the default and CNSA 2.0 requires ML-KEM-1024.');
    } else if (lowLevel) {
      add(WARN, 'Key exchange', 'Server prefers ML-KEM-512',
        `Stronger groups are supported (${names(pqGroups.filter((g) => mlkemLevel(g.name) > 512))}), but modern clients get ` +
        `${str(defaultGroup)}, which is NIST security category 1.`);
    } else {
      add(INFO, 'Key exchange', `Key exchange strength: ML-KEM-${best} (NIST category ${CATEGORY[best]})`,
        `Strongest group offered: ${names(pqGroups.filter((g) => mlkemLevel(g.name) === best))}.` +
        (defaultPq ? ` Modern clients get ${str(defaultGroup)}.` : ''));
    }
    if (pqHandshake.verified === true) {
      add(GOOD, 'Key exchange', `Post-quantum handshake verified with ${str(pqHandshake.group)}`,
        'The scanner completed a real ML-KEM key exchange with the server and decrypted its reply, ' +
        'so the support is working and not merely advertised.');
    } else if (pqHandshake.verified === false) {
      add(WARN, 'Key exchange', `Post-quantum handshake with ${str(pqHandshake.group)} failed`,
        `The server names this group, but the key exchange could not be completed (${str(pqHandshake.error)}) ` +
        'while a classical handshake worked. Clients offering ML-KEM may fail to connect or fall back.');
    }
  } else if (draftGroups.length) {
    kex = 'pq-draft';
    add(WARN, 'Key exchange', 'Only obsolete draft Kyber is offered',
      `${names(draftGroups)} predates FIPS 203. Browsers removed these code points, so real clients fall ` +
      'back to classical key exchange.');
  } else if (protocols['TLS 1.3']) {
    kex = 'classical';
    add(BAD, 'Key exchange', 'No post-quantum key exchange',
      `TLS 1.3 is enabled but only classical groups (${names(groups) || 'none detected'}) are accepted. Sessions ` +
      'recorded today can be decrypted once a cryptographically relevant quantum ' +
      'computer exists ("harvest now, decrypt later").');
  } else {
    kex = 'classical';
    add(BAD, 'Key exchange', 'No TLS 1.3, so no post-quantum key exchange',
      'ML-KEM key exchange is only defined for TLS 1.3. This server must enable ' +
      'TLS 1.3 before it can become quantum-safe.');
  }
  if (pqGroups.length && draftGroups.length) {
    add(INFO, 'Key exchange', 'Obsolete draft Kyber groups still enabled',
      `${names(draftGroups)} can be retired; clients use the final ML-KEM code points.`);
  }

  // ---------------- legacy protocols ----------------
  const legacy = ['SSL 3.0', 'TLS 1.0', 'TLS 1.1'].filter((v) => protocols[v]);
  const ssl3 = legacy.includes('SSL 3.0');
  if (legacy.length) {
    add(ssl3 ? BAD : WARN, 'Protocols', `Deprecated protocols enabled: ${legacy.join(', ')}`,
      'These versions are formally deprecated (RFC 8996 / RFC 7568) and can never ' +
      'negotiate post-quantum key exchange.');
  }
  if (protocols['TLS 1.2'] && pqGroups.length) {
    add(INFO, 'Protocols', 'TLS 1.2 fallback is classical-only',
      'Clients that cannot speak TLS 1.3 still connect with classical ECDHE/RSA. ' +
      "TLS 1.3's downgrade protection stops an attacker forcing this on modern clients.");
  }
  if (!protocols['TLS 1.3'] && !protocols['TLS 1.2']) {
    add(BAD, 'Protocols', 'No TLS 1.2 or 1.3', 'Only obsolete protocol versions are accepted.');
  }

  // ---------------- cipher suites ----------------
  const suites12 = tls12.ciphers ?? [];
  const flagged = (c, flags) => flags.some((f) => c.weak.includes(f));
  const broken = suites12.filter((c) => flagged(c, ['no encryption', 'export-grade', 'unauthenticated'])).map((c) => c.name);
  const weak = suites12.filter((c) => flagged(c, ['RC4', 'DES/3DES', 'MD5']) && !broken.includes(c.name)).map((c) => c.name);
  const noFs = suites12.filter((c) => !c.forward_secrecy).map((c) => c.name);
  if (broken.length) add(BAD, 'Ciphers', 'Broken cipher suites accepted', broken.join(', '));
  if (weak.length) add(WARN, 'Ciphers', 'Weak cipher suites accepted', weak.join(', '));
  if (noFs.length) {
    add(WARN, 'Ciphers', `Cipher suites without forward secrecy (${noFs.length})`,
      "Static RSA key transport: anyone who later factors the certificate key (Shor's " +
      'algorithm) can decrypt every recorded session. ' + noFs.slice(0, 6).join(', ') +
      (noFs.length > 6 ? ' ...' : ''));
  }
  if (tls12.dh_bits && tls12.dh_bits < 2048) {
    add(WARN, 'Ciphers', `Small Diffie-Hellman group (${Math.trunc(tls12.dh_bits)} bits)`,
      'Finite-field DH below 2048 bits is weak even against classical attackers.');
  }

  const allSuites = [...(tls13.ciphers ?? []), ...suites12];
  if (allSuites.length) {
    const strong = allSuites.filter((c) => c.key_bits >= 256);
    if (strong.length === allSuites.length) {
      add(GOOD, 'Ciphers', 'All symmetric ciphers use 256-bit keys',
        "256-bit keys keep ~128 bits of security against Grover's algorithm " +
        '(the CNSA 2.0 requirement).');
    } else if (strong.length) {
      add(INFO, 'Ciphers', '128-bit symmetric ciphers also accepted',
        'AES-128 is still considered adequate by NIST (security category 1), but ' +
        'CNSA 2.0 and other conservative profiles require AES-256. 256-bit suites ' +
        'are available here.');
    } else {
      add(WARN, 'Ciphers', 'No 256-bit symmetric cipher available',
        "Grover's algorithm halves effective key length; enable AES-256-GCM or " +
        'ChaCha20-Poly1305.');
    }
  }

  // ---------------- authentication ----------------
  const cert = result.certificate || {};
  const chain = readableChain(result);
  let auth = 'unknown';
  if (chain.length) {
    const leaf = chain[0];
    const signedWith = str(leaf.signature_algorithm);
    // The root's self-signature is not relied upon, so only check non-self-signed links.
    const links = chain.filter((c) => !c.self_signed);
    const sigsPq = (links.length ? links : chain).every((c) => c.signature_post_quantum);
    if (leaf.key_post_quantum && sigsPq) {
      auth = 'pq';
      add(GOOD, 'Authentication', 'Post-quantum certificate chain',
        `Leaf key ${str(leaf.key_type)}, signed with ${signedWith}.`);
    } else if (leaf.key_post_quantum || chain.some((c) => c.signature_post_quantum)) {
      auth = 'partial';
      add(INFO, 'Authentication', 'Partially post-quantum certificate chain',
        `Leaf key ${str(leaf.key_type)}, signed with ${signedWith}. Still classical: ` +
        `${chain.filter((c) => !linkIsPq(c)).map((c) => describeLink(c, chain)).join('; ')}.`);
    } else {
      auth = 'classical';
      const bits = leaf.key_bits ? ` ${Math.trunc(leaf.key_bits)}-bit` : '';
      add(INFO, 'Authentication', `Classical certificate (${str(leaf.key_type)}${bits})`,
        `Signed with ${signedWith}. A future quantum computer could forge this identity, but ` +
        'that needs a live attack at that time and cannot be applied retroactively ' +
        "to today's traffic. Publicly trusted CAs do not issue ML-DSA certificates " +
        'yet, so this is expected for now.');
    }
    if (leaf.key_type === 'RSA' && (leaf.key_bits || 0) < 2048) {
      add(BAD, 'Authentication', 'RSA key below 2048 bits', 'Breakable classically.');
    }
    if (/sha1|md5/i.test(leaf.signature_algorithm)) {
      add(BAD, 'Authentication', 'Certificate signed with a broken hash', leaf.signature_algorithm);
    }
    const days = daysUntil(leaf.not_after);
    if (days !== null && days < 0) {
      add(BAD, 'Authentication', 'Certificate expired', `Expired ${-days} days ago.`);
    } else if (days !== null && days < 14) {
      add(WARN, 'Authentication', `Certificate expires in ${days} days`, '');
    }
  }
  // `trusted: null` means the chain was not verified; only an explicit false counts against the server.
  const untrusted = cert.trusted === false;
  if (untrusted) {
    add(WARN, 'Authentication', 'Certificate not trusted by the scanner', cert.trust_error || 'Validation failed.');
  }

  // ---------------- transport extras ----------------
  const http = result.http || {};
  if (http.http3) {
    add(INFO, 'Transport', 'HTTP/3 (QUIC) advertised',
      'This scan covers TLS over TCP. QUIC uses the same TLS 1.3 library on most ' +
      'stacks, so its group support is normally identical, but it was not probed.');
  }
  if (http.status && !http.hsts) {
    add(INFO, 'Transport', 'No HSTS header',
      'Without Strict-Transport-Security a network attacker can keep first visits ' +
      'on plain HTTP, bypassing TLS entirely.');
  }

  // ---------------- grade ----------------
  const modernFloor = !legacy.length && !weak.length && !broken.length;
  const fatal = broken.length > 0 || ssl3 || !(protocols['TLS 1.2'] || protocols['TLS 1.3']);
  let grade;
  if (fatal) grade = 'F';
  else if (kex === 'pq') {
    const clean = modernFloor && defaultPq && !untrusted && pqHandshake.verified !== false && !lowLevel;
    grade = clean && auth === 'pq' ? 'A+' : clean ? 'A' : 'B';
  } else grade = protocols['TLS 1.3'] && modernFloor ? 'C' : 'D';

  let verdict, summary;
  if (grade === 'A+') {
    [verdict, summary] = ['Quantum-safe', 'Post-quantum key exchange and post-quantum authentication.'];
  } else if (kex === 'pq' && (grade === 'A' || grade === 'B')) {
    verdict = 'Quantum-safe key exchange';
    summary = auth !== 'pq'
      ? 'Confidentiality is protected against harvest-now-decrypt-later. ' +
        'Authentication is still classical, like the rest of the public Web PKI.'
      : 'Post-quantum key exchange and certificate, with configuration caveats.';
    if (grade === 'B') summary += ' Configuration issues hold the grade back.';
  } else if (grade === 'F') {
    verdict = 'Insecure today';
    summary = 'Broken against classical attackers; quantum readiness is moot until this is fixed.';
  } else {
    verdict = 'Not quantum-safe';
    summary = 'Key exchange is classical only: traffic recorded today is exposed to future quantum decryption.';
  }

  const assessment = {
    grade, verdict, summary, key_exchange: kex, authentication: auth, default_group: defaultGroup,
    findings: bySeverity(findings),
  };
  assessment.features = tlsFeatures(result, assessment);
  return assessment;
}

function finish(grade, kex, auth, defaultGroup, findings, pqSummary, classicalSummary) {
  let verdict, summary;
  if (grade === 'A+') {
    [verdict, summary] = ['Quantum-safe', 'Post-quantum key exchange and post-quantum authentication.'];
  } else if (kex === 'pq') {
    [verdict, summary] = ['Quantum-safe key exchange', pqSummary];
    if (grade === 'B') summary += ' Configuration issues hold the grade back.';
  } else if (grade === 'F') {
    verdict = 'Insecure today';
    summary = 'Broken against classical attackers; quantum readiness is moot until this is fixed.';
  } else {
    [verdict, summary] = ['Not quantum-safe', classicalSummary];
  }
  return {
    grade, verdict, summary, key_exchange: kex, authentication: auth, default_group: defaultGroup,
    findings: bySeverity(findings),
  };
}

/** Grade an SSH server from its KEXINIT. Same scale as TLS. */
export function assessSsh(result) {
  const assessment = gradeSsh(result.ssh);
  assessment.features = sshFeatures(result);
  return assessment;
}

function gradeSsh(ssh) {
  const findings = [];
  const add = (...args) => findings.push(finding(...args));
  const version = ssh.protocol_version ?? '';
  if (!('kex' in ssh)) {
    add(BAD, 'Protocols', 'SSH protocol 1 only',
      `SSH-1 has been broken for two decades. Banner: ${str(ssh.banner)}`);
    return finish('F', 'classical', 'unknown', null, findings, '', '');
  }
  if (version === '1.99') {
    add(WARN, 'Protocols', 'Server still accepts SSH protocol 1',
      'The banner announces 1.99, meaning SSH-1 clients are accepted.');
  }

  const { kex, host_keys: hostKeys, ciphers, macs } = ssh;
  const pq = kex.filter(isPq);
  const defaultKex = ssh.modern_client_kex ?? null;
  if (pq.length) {
    add(GOOD, 'Key exchange', 'Post-quantum key exchange supported',
      `Hybrid methods offered: ${names(pq)}. In SSH the client's preference decides, and ` +
      'OpenSSH has preferred post-quantum hybrids since 9.0, so current clients ' +
      `negotiate ${str(defaultKex)}.`);
    if (!pq.some((k) => k.name.includes('mlkem'))) {
      add(INFO, 'Key exchange', 'No ML-KEM method yet',
        'Only pre-standard hybrids are offered. They are considered sound, but ' +
        'mlkem768x25519-sha256 (OpenSSH 9.9+) is the NIST-standardised choice.');
    }
  } else {
    add(BAD, 'Key exchange', 'No post-quantum key exchange',
      `Only classical methods are offered (${names(kex.slice(0, 6))}). Sessions recorded today, including ` +
      'anything typed or transferred, can be decrypted once a large quantum computer ' +
      'exists. OpenSSH 9.0 or later enables a hybrid by default.');
  }

  const weakNames = (xs) => xs.filter((x) => x.weak).map((x) => x.name);
  const weakLists = [
    ['key exchange methods', weakNames(kex)], ['host key algorithms', weakNames(hostKeys)],
    ['ciphers', weakNames(ciphers)], ['MACs', weakNames(macs)],
  ];
  const broken = [
    ...ciphers.filter((c) => c.weak === 'no encryption' || c.weak === 'RC4'),
    ...macs.filter((m) => m.weak === 'no integrity'),
  ].map((x) => x.name);
  for (const [label, list] of weakLists) {
    if (list.length) add(WARN, 'Ciphers', `Weak ${label} accepted`, list.join(', '));
  }
  if (!ssh.strict_kex && ciphers.some((c) => c.name.includes('chacha20') || c.name.endsWith('-cbc'))) {
    add(INFO, 'Protocols', 'No strict key exchange',
      'The server does not announce kex-strict (the Terrapin, CVE-2023-48795, ' +
      'countermeasure) while offering affected ciphers.');
  }

  const strong = ciphers.filter((c) => c.key_bits >= 256);
  if (strong.length && strong.length < ciphers.length) {
    add(INFO, 'Ciphers', '128-bit symmetric ciphers also accepted',
      "Grover's algorithm halves effective key length; 256-bit ciphers are available.");
  } else if (!strong.length) {
    add(WARN, 'Ciphers', 'No 256-bit symmetric cipher available', '');
  }

  const pqKeys = hostKeys.filter((k) => k.kind === 'pq');
  const auth = !pqKeys.length ? 'classical' : pqKeys.length === hostKeys.length ? 'pq' : 'partial';
  if (auth === 'classical') {
    add(INFO, 'Authentication', 'Classical host keys',
      `${names(hostKeys)}. No post-quantum host key type is standardised for SSH yet; forging a ` +
      'host key needs a live attack with a quantum computer and cannot be applied ' +
      'to recorded sessions.');
  } else {
    add(GOOD, 'Authentication', 'Post-quantum host key offered', names(pqKeys));
  }

  const weakAny = weakLists.some(([, list]) => list.length) || version === '1.99';
  let grade;
  if (broken.length) {
    grade = 'F';
    add(BAD, 'Ciphers', 'Broken algorithms accepted', broken.join(', '));
  } else if (pq.length) grade = weakAny ? 'B' : auth === 'pq' ? 'A+' : 'A';
  else grade = weakAny ? 'D' : 'C';
  return finish(grade, pq.length ? 'pq' : 'classical', auth, defaultKex, findings,
    'Current OpenSSH clients negotiate a post-quantum hybrid; host keys are still classical.',
    'Key exchange is classical only: sessions recorded today are exposed to future quantum decryption.');
}

/** Grade an IKEv2 gateway from its IKE_SA_INIT behaviour. */
export function assessIke(result) {
  const assessment = gradeIke(result.ike);
  assessment.features = ikeFeatures(result);
  return assessment;
}

function gradeIke(ike) {
  const findings = [];
  const add = (...args) => findings.push(finding(...args));
  if (ike.ike_version !== 'IKEv2') {
    add(BAD, 'Protocols', `Gateway answers with ${str(ike.ike_version)} only`,
      'IKEv1 is deprecated (RFC 9395) and has no post-quantum key exchange. ' +
      'Migrate to IKEv2 first.');
    return finish('D', 'classical', 'unknown', null, findings, '', 'IKEv1 has no post-quantum key exchange.');
  }

  const negotiated = ike.negotiated || {};
  const addKe = negotiated.additional_key_exchange;
  const mlkem = ike.mlkem.filter((m) => m.supported).map((m) => m.name);
  const groups = ike.groups.filter((g) => g.supported);
  const defaultGroup = addKe ? `${str(negotiated.group)} + ${str(addKe)}` : negotiated.group ?? null;

  if (mlkem.length) {
    add(GOOD, 'Key exchange', 'Post-quantum key exchange supported',
      `The gateway accepts ${mlkem.join(', ')} as an additional key exchange (RFC 9370) on top of ` +
      'a classical group, a hybrid construction.');
    if (addKe) {
      add(GOOD, 'Key exchange', 'ML-KEM selected when offered',
        `Offered proposals with and without ML-KEM, the gateway chose ${defaultGroup}.`);
    } else {
      add(WARN, 'Key exchange', 'Gateway prefers a classical-only proposal',
        'ML-KEM is accepted when it is the only option, but with a free choice ' +
        `the gateway selected ${str(defaultGroup || 'a classical group')} without it.`);
    }
  } else {
    add(BAD, 'Key exchange', 'No post-quantum key exchange',
      'No ML-KEM additional key exchange was accepted; tunnels are keyed with ' +
      `classical ${names(groups) || 'Diffie-Hellman'} only. VPN traffic recorded today can be decrypted once a large ` +
      'quantum computer exists.');
  }
  if (ike.ppk) {
    add(mlkem.length ? INFO : GOOD, 'Key exchange', 'Post-quantum preshared keys (PPK) supported',
      'The gateway announces RFC 8784 support. A PPK mixed into the key derivation ' +
      'protects tunnels against quantum attack even with classical Diffie-Hellman, ' +
      'but only for peers that are actually configured with one, which cannot be ' +
      'seen from outside.');
  }
  if (ike.rejection && !nonEmpty(negotiated)) {
    add(INFO, 'Protocols', `Broad proposal was rejected (${str(ike.rejection)})`,
      "The gateway answered but did not accept the scanner's general proposal; " +
      'results come from narrower probes and may be incomplete.');
  }

  const weakGroups = groups.filter((g) => g.weak).map((g) => g.name);
  if (weakGroups.length) {
    add(WARN, 'Ciphers', `Weak Diffie-Hellman groups accepted: ${weakGroups.join(', ')}`,
      'Groups below 2048 bits are within reach of classical attackers (RFC 8247 ' +
      'says MUST NOT / SHOULD NOT).');
  }
  if (ike.accepts_3des) add(WARN, 'Ciphers', '3DES accepted', 'A 64-bit block cipher deprecated for IKEv2.');
  if (negotiated.encryption) {
    if (negotiated.encryption_bits >= 256) {
      add(GOOD, 'Ciphers', `256-bit encryption negotiated (${str(negotiated.encryption)})`,
        "Keeps ~128 bits of security against Grover's algorithm.");
    } else {
      add(INFO, 'Ciphers', `Negotiated ${str(negotiated.encryption)}`,
        'Conservative profiles such as CNSA 2.0 require 256-bit keys.');
    }
  }
  add(INFO, 'Authentication', 'Authentication method not visible',
    'IKE peers authenticate inside the encrypted IKE_AUTH exchange, which an outside ' +
    'scan cannot see.' + (ike.cert_auth_requested ? ' The gateway requested a certificate.' : ''));

  const weakAny = weakGroups.length > 0 || Boolean(ike.accepts_3des);
  const grade = mlkem.length ? (addKe && !weakAny ? 'A' : 'B') : weakAny ? 'D' : 'C';
  return finish(grade, mlkem.length ? 'pq' : 'classical', 'unknown', defaultGroup, findings,
    'The gateway negotiates ML-KEM alongside classical Diffie-Hellman for peers that offer it.',
    'Key exchange is classical only: tunnel traffic recorded today is exposed to future ' +
    'quantum decryption' + (ike.ppk ? ' unless peers use PPKs.' : '.'));
}

// --------------------------------------------------------------------------
// Quantum-safe feature checklist: what each feature is, what it does, and
// whether this server has it. Shown as its own table on every result.
// --------------------------------------------------------------------------

const WHAT = {
  pq_kex: "Agrees the session's secret key using ML-KEM (FIPS 203), a lattice-based method that Shor's " +
    'algorithm cannot break. This is what stops "harvest now, decrypt later": traffic recorded ' +
    'today stays unreadable even to a future quantum computer.',
  hybrid: 'Runs a classical key exchange (such as X25519) and a post-quantum one together and mixes both ' +
    'results into the key. An attacker has to break both, so the connection is never weaker than ' +
    "today's, even if a flaw is later found in the newer algorithm.",
  pq_default: 'The server picks the post-quantum group whenever the client offers one, so current ' +
    'browsers get quantum-safe key exchange automatically instead of only on request.',
  tls13: 'The only TLS version that can carry ML-KEM. It also removes key exchanges without forward ' +
    'secrecy and protects the negotiation itself against downgrade attacks.',
  forward_secrecy: 'Uses a fresh, throw-away key pair for every session. Stealing or later breaking the ' +
    "server's long-term key does not unlock past sessions; an attacker must attack each " +
    'recorded session separately.',
  pq_auth: "Proves the server's identity with a signature a quantum computer cannot forge: ML-DSA " +
    '(FIPS 204) or SLH-DSA (FIPS 205). Without it, a future quantum attacker could impersonate ' +
    'the server, but only in a live attack, not against recorded traffic.',
  sym256: "Encrypts the data with 256-bit keys (AES-256 or ChaCha20). Grover's algorithm at most halves " +
    'the effective key length, so 256-bit keys keep about 128 bits of security against a quantum ' +
    'attacker.',
  hash384: 'Uses SHA-384 for the handshake transcript and key derivation, keeping a wide margin against ' +
    'quantum collision and preimage searches. Required by the CNSA 2.0 profile.',
  mlkem_level: 'ML-KEM comes in three sizes. ML-KEM-512 is NIST security category 1 (comparable to AES-128), ' +
    'ML-KEM-768 is category 3 (AES-192) and the recommended default, ML-KEM-1024 is category 5 (AES-256). ' +
    'Larger sets cost more bytes per handshake and give more margin if lattice attacks improve.',
  cnsa2: 'CNSA 2.0 is the US profile for national security systems. For key exchange it requires ML-KEM-1024, ' +
    'together with AES-256 and SHA-384. Most public sites do not need it; ML-KEM-768 is the general recommendation.',
  ssh_pq_kex: 'Agrees the session key with a post-quantum hybrid (ML-KEM-768 or Streamlined NTRU Prime ' +
    'combined with X25519). Protects recorded SSH sessions, including passwords and file ' +
    'transfers, from later quantum decryption.',
  ssh_mlkem: 'The NIST-standardised hybrid, mlkem768x25519-sha256, default in OpenSSH 10. Preferred ' +
    'where compliance requires FIPS-approved algorithms.',
  ssh_pq_hostkey: 'Identifies the server with a host key a quantum computer cannot forge. No such key ' +
    'type is standardised for SSH yet, so its absence is normal today.',
  ike_addke: 'Adds an ML-KEM exchange on top of the classical Diffie-Hellman when the tunnel is set up ' +
    '(RFC 9370). The tunnel keys depend on both, so recorded VPN traffic stays safe from a ' +
    'future quantum computer.',
  ike_intermediate: 'An extra IKEv2 message exchange (RFC 9242) that carries post-quantum public keys, ' +
    'which are too large for the first packet. A prerequisite for ML-KEM in IKEv2.',
  ike_ppk: 'Mixes a pre-shared secret into the tunnel keys (RFC 8784). Even with classical ' +
    'Diffie-Hellman, an attacker without that secret cannot derive the keys, quantum computer or ' +
    'not. Only protects peers that are actually configured with one.',
};

const feature = (id, name, status, detail) => ({ id, name, status, detail, what: WHAT[id] });

function tlsFeatures(result, assessment) {
  const protocols = Object.fromEntries((result.protocols ?? []).map((p) => [p.id, p.supported]));
  const tls13 = result.tls13 || {};
  const pqHandshake = tls13.pq_handshake || {};
  const tls12 = result.tls12 || {};
  const groups = (tls13.groups ?? []).filter((g) => g.supported);
  const pq = groups.filter(isPq);
  const hybrids = groups.filter((g) => g.kind === 'pq-hybrid');
  const defaultPq = PQ_KINDS.includes(tls13.selected_pq_first_kind);
  const suites13 = tls13.ciphers ?? [], suites12 = tls12.ciphers ?? [];
  const suites = [...suites13, ...suites12];
  const noFs = suites12.filter((c) => !c.forward_secrecy);
  const hasFs = suites13.length > 0 || noFs.length < suites12.length;
  const chain = readableChain(result), [leaf] = chain;
  const strong = suites.filter((c) => c.key_bits >= 256);
  const allStrong = strong.length === suites.length;
  const sha384 = suites.find((c) => c.name.endsWith('SHA384'));
  const best = Math.max(0, ...pq.map((g) => mlkemLevel(g.name)));
  const chosen = defaultPq ? mlkemLevel(tls13.selected_pq_first) : 0;
  const low = best === 512 || chosen === 512;
  const aes256sha384 = suites13.some((c) => c.name === 'TLS_AES_256_GCM_SHA384');
  return [
    feature('pq_kex', 'Post-quantum key exchange (ML-KEM)', !pq.length ? NO : pqHandshake.verified === false ? PARTIAL : YES,
      !pq.length ? 'No ML-KEM group accepted.'
        : names(pq) + (pqHandshake.verified === true ? `. Verified by a completed handshake with ${str(pqHandshake.group)}.`
          : pqHandshake.verified === false ? `. The handshake with ${str(pqHandshake.group)} failed.` : '')),
    feature('hybrid', 'Hybrid key exchange', hybrids.length ? YES : NO,
      hybrids.length ? names(hybrids) : pq.length ? 'Only pure ML-KEM is offered.' : 'Not available.'),
    feature('pq_default', 'Post-quantum by default',
      !defaultPq ? NO : tls13.pq_enforced ? YES : PARTIAL,
      defaultPq
        ? (tls13.pq_enforced ? 'Chosen even when the client ranks classical groups first.'
          : 'Chosen when the client lists it first, as browsers do.')
        : pq.length ? `Supported, but the server chose ${str(tls13.selected_pq_first)}.` : 'Not available.'),
    feature('tls13', 'TLS 1.3', protocols['TLS 1.3'] ? YES : NO,
      protocols['TLS 1.3'] ? 'Enabled.' : 'Not enabled; ML-KEM cannot be negotiated.'),
    feature('forward_secrecy', 'Forward secrecy', !hasFs ? NO : noFs.length ? PARTIAL : YES,
      !hasFs ? 'Not available.'
        : noFs.length ? `${noFs.length} cipher suite(s) without it are still accepted.`
          : 'Every accepted cipher suite provides it.'),
    feature('pq_auth', 'Post-quantum certificate (ML-DSA / SLH-DSA)',
      { pq: YES, partial: PARTIAL, classical: NO }[assessment.authentication] ?? UNKNOWN,
      leaf ? chainSummary(chain) : 'Certificate could not be read.'),
    feature('sym256', '256-bit symmetric encryption', !strong.length ? NO : allStrong ? YES : PARTIAL,
      !strong.length ? 'Not available.'
        : allStrong ? 'All accepted ciphers use 256-bit keys.' : 'Available; 128-bit ciphers are accepted too.'),
    feature('hash384', 'SHA-384 handshake hashing', sha384 ? YES : NO,
      sha384 ? `Available (${sha384.name}).` : 'Only SHA-256 based suites.'),
    feature('mlkem_level', 'ML-KEM security level', !best ? NO : low ? PARTIAL : YES,
      !best ? 'No ML-KEM group accepted.'
        : `Strongest offered: ML-KEM-${best} (NIST category ${CATEGORY[best]}).` +
          (defaultPq ? ` Modern clients get ${str(tls13.selected_pq_first)} (category ${CATEGORY[chosen]}).` : '')),
    feature('cnsa2', 'CNSA 2.0 key exchange (ML-KEM-1024)', best !== 1024 ? NO : chosen === 1024 && aes256sha384 ? YES : PARTIAL,
      best !== 1024 ? 'No ML-KEM-1024 group accepted.'
        : chosen !== 1024 ? `ML-KEM-1024 is accepted, but modern clients get ${str(tls13.selected_pq_first)}.`
          : aes256sha384 ? 'ML-KEM-1024 is preferred, with AES-256 and SHA-384. Certificates are not part of this line.'
            : 'ML-KEM-1024 is preferred, but TLS_AES_256_GCM_SHA384 is not accepted.'),
  ];
}

function sshFeatures({ ssh }) {
  const kex = ssh.kex ?? [];
  const pq = kex.filter(isPq);
  const mlkem = kex.filter((k) => k.name.includes('mlkem'));
  const pqKeys = (ssh.host_keys ?? []).filter((k) => k.kind === 'pq');
  const ciphers = ssh.ciphers ?? [];
  const strong = ciphers.filter((c) => c.key_bits >= 256);
  const allStrong = strong.length === ciphers.length;
  return [
    feature('ssh_pq_kex', 'Post-quantum hybrid key exchange', pq.length ? YES : NO,
      pq.length ? names(pq) : 'Only classical methods are offered.'),
    feature('ssh_mlkem', 'ML-KEM hybrid (FIPS 203)', mlkem.length ? YES : NO,
      mlkem.length ? names(mlkem) : pq.length ? 'Only the earlier NTRU Prime hybrid.' : 'Not available.'),
    feature('ssh_pq_hostkey', 'Post-quantum host key', pqKeys.length ? YES : NO,
      pqKeys.length ? names(pqKeys) : 'Classical host keys only.'),
    feature('sym256', '256-bit symmetric encryption', !strong.length ? NO : allStrong ? YES : PARTIAL,
      !strong.length ? 'Not available.'
        : allStrong ? 'All offered ciphers use 256-bit keys.' : 'Available; shorter keys are offered too.'),
  ];
}

function ikeFeatures({ ike }) {
  const negotiated = ike.negotiated || {};
  const addKe = negotiated.additional_key_exchange;
  const mlkem = (ike.mlkem ?? []).filter((m) => m.supported).map((m) => m.name);
  return [
    feature('ike_addke', 'ML-KEM additional key exchange', !mlkem.length ? NO : addKe ? YES : PARTIAL,
      !mlkem.length ? 'Not accepted.'
        : mlkem.join(', ') + (addKe ? '.' : '; accepted, but not chosen when a classical-only option is offered.')),
    feature('ike_intermediate', 'Intermediate exchange', ike.intermediate ? YES : NO,
      ike.intermediate ? 'Announced by the gateway.' : 'Not announced.'),
    feature('ike_ppk', 'Post-quantum preshared keys (PPK)', ike.ppk ? YES : NO,
      ike.ppk ? 'Supported; whether peers use one is not visible from outside.' : 'Not announced.'),
    feature('sym256', '256-bit symmetric encryption',
      !negotiated.encryption ? UNKNOWN : negotiated.encryption_bits >= 256 ? YES : NO,
      negotiated.encryption ? `Negotiated ${str(negotiated.encryption)}.` : 'Nothing negotiated.'),
  ];
}

/** A certificate resists a quantum forger only when its own key and the signature on it both do. */
function linkIsPq(cert) {
  return Boolean(cert.key_post_quantum && cert.signature_post_quantum);
}

function describeLink(cert, chain) {
  const role = cert === chain[0] ? 'leaf' : cert.self_signed ? 'root' : 'intermediate';
  const name = cert.subject_cn ? ` ${str(cert.subject_cn)}` : '';
  return `${role}${name} (${str(cert.key_type)} key, signed with ${str(cert.signature_algorithm)})`;
}

/** Every certificate the server sent, one by one: a chain is only as quantum-safe as its weakest link. */
function chainSummary(chain) {
  const safe = chain.filter(linkIsPq).length;
  return `${safe} of ${chain.length} certificate(s) sent are post-quantum: ` +
    `${chain.map((c) => describeLink(c, chain)).join('; ')}.`;
}

const CATEGORY = { 512: 1, 768: 3, 1024: 5 };

/** The ML-KEM parameter set inside a TLS group name, or 0 when it has none. */
function mlkemLevel(name) {
  const found = /MLKEM(512|768|1024)/i.exec(String(name ?? ''));
  return found ? Number(found[1]) : 0;
}
