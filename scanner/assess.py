"""Turn raw scan facts into a grade, a verdict and human-readable findings.

Grading scale (documented in README.md and on the site):

  A+  Post-quantum key exchange negotiated by default AND a post-quantum
      (or composite) certificate chain, with no legacy protocol baggage.
  A   Post-quantum key exchange negotiated by default with modern clients;
      only TLS 1.2+ and no broken ciphers.
  B   Post-quantum key exchange is available, but something undermines it:
      legacy protocols/ciphers still enabled, an untrusted certificate, or
      the server only picks the PQ group when the client insists.
  C   No post-quantum key exchange (or only obsolete draft Kyber), but an
      otherwise modern TLS 1.3 configuration.
  D   No post-quantum key exchange and a dated configuration (no TLS 1.3,
      TLS 1.0/1.1 enabled, weak ciphers, or no forward secrecy).
  F   Broken today, quantum computer or not: SSL 3.0, no TLS 1.2+, or
      NULL/export/anonymous cipher suites.
"""

from datetime import datetime, timezone

GOOD, INFO, WARN, BAD = "good", "info", "warn", "bad"


def _finding(severity, area, title, detail):
    return {"severity": severity, "area": area, "title": title, "detail": detail}


def assess(result):
    findings = []
    protocols = {p["id"]: p["supported"] for p in result.get("protocols", [])}
    tls13 = result.get("tls13") or {}
    tls12 = result.get("tls12") or {}
    groups = [g for g in tls13.get("groups", []) if g["supported"]]
    pq_groups = [g for g in groups if g["kind"] in ("pq-hybrid", "pq")]
    draft_groups = [g for g in groups if g["kind"] == "pq-draft"]
    default_group = tls13.get("selected_pq_first")
    default_kind = tls13.get("selected_pq_first_kind")

    # ---------------- key exchange ----------------
    if pq_groups:
        kex = "pq"
        names = ", ".join(g["name"] for g in pq_groups)
        findings.append(_finding(GOOD, "Key exchange", "Post-quantum key exchange supported",
                                 "TLS 1.3 groups offering ML-KEM (FIPS 203): %s." % names))
        if default_kind in ("pq-hybrid", "pq"):
            findings.append(_finding(GOOD, "Key exchange", "Modern clients get %s" % default_group,
                                     "When a client lists post-quantum groups first (as current Chrome, Firefox, "
                                     "Edge and Safari do), the server selects %s. Traffic recorded today cannot be "
                                     "decrypted later by a quantum computer." % default_group))
        else:
            findings.append(_finding(WARN, "Key exchange", "Server prefers a classical group",
                                     "ML-KEM is supported, but the server chose %s even when post-quantum groups "
                                     "were listed first." % (default_group or "a classical group")))
        if tls13.get("pq_enforced"):
            findings.append(_finding(GOOD, "Key exchange", "Server enforces post-quantum preference",
                                     "Even when the client ranks classical groups first, the server picks %s."
                                     % tls13.get("selected_classical_first")))
        elif default_kind in ("pq-hybrid", "pq"):
            findings.append(_finding(INFO, "Key exchange", "Group choice follows the client's order",
                                     "A client that lists classical groups first gets %s. Fine for browsers, "
                                     "which rank ML-KEM hybrids first." % tls13.get("selected_classical_first")))
        if all(g["kind"] == "pq" for g in pq_groups):
            findings.append(_finding(INFO, "Key exchange", "Pure ML-KEM only, no hybrid",
                                     "Hybrids keep a classical safety net in case ML-KEM is ever weakened; "
                                     "most guidance (IETF, BSI, ANSSI) currently recommends hybrids."))
    elif draft_groups:
        kex = "pq-draft"
        findings.append(_finding(WARN, "Key exchange", "Only obsolete draft Kyber is offered",
                                 "%s predates FIPS 203. Browsers removed these code points, so real clients fall "
                                 "back to classical key exchange." % ", ".join(g["name"] for g in draft_groups)))
    elif protocols.get("TLS 1.3"):
        kex = "classical"
        findings.append(_finding(BAD, "Key exchange", "No post-quantum key exchange",
                                 "TLS 1.3 is enabled but only classical groups (%s) are accepted. Sessions "
                                 "recorded today can be decrypted once a cryptographically relevant quantum "
                                 "computer exists (\"harvest now, decrypt later\")."
                                 % (", ".join(g["name"] for g in groups) or "none detected")))
    else:
        kex = "classical"
        findings.append(_finding(BAD, "Key exchange", "No TLS 1.3, so no post-quantum key exchange",
                                 "ML-KEM key exchange is only defined for TLS 1.3. This server must enable "
                                 "TLS 1.3 before it can become quantum-safe."))
    if pq_groups and draft_groups:
        findings.append(_finding(INFO, "Key exchange", "Obsolete draft Kyber groups still enabled",
                                 "%s can be retired; clients use the final ML-KEM code points."
                                 % ", ".join(g["name"] for g in draft_groups)))

    # ---------------- legacy protocols ----------------
    legacy = [v for v in ("SSL 3.0", "TLS 1.0", "TLS 1.1") if protocols.get(v)]
    if legacy:
        findings.append(_finding(BAD if "SSL 3.0" in legacy else WARN, "Protocols",
                                 "Deprecated protocols enabled: %s" % ", ".join(legacy),
                                 "These versions are formally deprecated (RFC 8996 / RFC 7568) and can never "
                                 "negotiate post-quantum key exchange."))
    if protocols.get("TLS 1.2") and pq_groups:
        findings.append(_finding(INFO, "Protocols", "TLS 1.2 fallback is classical-only",
                                 "Clients that cannot speak TLS 1.3 still connect with classical ECDHE/RSA. "
                                 "TLS 1.3's downgrade protection stops an attacker forcing this on modern clients."))
    if not protocols.get("TLS 1.3") and not protocols.get("TLS 1.2"):
        findings.append(_finding(BAD, "Protocols", "No TLS 1.2 or 1.3", "Only obsolete protocol versions are accepted."))

    # ---------------- cipher suites ----------------
    suites12 = tls12.get("ciphers", [])
    broken = [c["name"] for c in suites12 if set(c["weak"]) & {"no encryption", "export-grade", "unauthenticated"}]
    weak = [c["name"] for c in suites12 if set(c["weak"]) & {"RC4", "DES/3DES", "MD5"} and c["name"] not in broken]
    no_fs = [c["name"] for c in suites12 if not c["forward_secrecy"]]
    if broken:
        findings.append(_finding(BAD, "Ciphers", "Broken cipher suites accepted", ", ".join(broken)))
    if weak:
        findings.append(_finding(WARN, "Ciphers", "Weak cipher suites accepted", ", ".join(weak)))
    if no_fs:
        findings.append(_finding(WARN, "Ciphers", "Cipher suites without forward secrecy (%d)" % len(no_fs),
                                 "Static RSA key transport: anyone who later factors the certificate key (Shor's "
                                 "algorithm) can decrypt every recorded session. " + ", ".join(no_fs[:6])
                                 + (" ..." if len(no_fs) > 6 else "")))
    if tls12.get("dh_bits") and tls12["dh_bits"] < 2048:
        findings.append(_finding(WARN, "Ciphers", "Small Diffie-Hellman group (%d bits)" % tls12["dh_bits"],
                                 "Finite-field DH below 2048 bits is weak even against classical attackers."))

    all_suites = tls13.get("ciphers", []) + suites12
    if all_suites:
        strong = [c for c in all_suites if c["key_bits"] >= 256]
        if strong and len(strong) == len(all_suites):
            findings.append(_finding(GOOD, "Ciphers", "All symmetric ciphers use 256-bit keys",
                                     "256-bit keys keep ~128 bits of security against Grover's algorithm "
                                     "(the CNSA 2.0 requirement)."))
        elif strong:
            findings.append(_finding(INFO, "Ciphers", "128-bit symmetric ciphers also accepted",
                                     "AES-128 is still considered adequate by NIST (security category 1), but "
                                     "CNSA 2.0 and other conservative profiles require AES-256. 256-bit suites "
                                     "are available here."))
        else:
            findings.append(_finding(WARN, "Ciphers", "No 256-bit symmetric cipher available",
                                     "Grover's algorithm halves effective key length; enable AES-256-GCM or "
                                     "ChaCha20-Poly1305."))

    # ---------------- authentication ----------------
    cert = result.get("certificate") or {}
    chain = [c for c in cert.get("chain", []) if "error" not in c]
    auth = "unknown"
    if chain:
        leaf = chain[0]
        leaf_pq = leaf["key_post_quantum"]
        # The root's self-signature is not relied upon, so only check non-self-signed links.
        sig_links = [c for c in chain if not c["self_signed"]] or chain
        sigs_pq = all(c["signature_post_quantum"] for c in sig_links)
        if leaf_pq and sigs_pq:
            auth = "pq"
            findings.append(_finding(GOOD, "Authentication", "Post-quantum certificate chain",
                                     "Leaf key %s, signed with %s." % (leaf["key_type"], leaf["signature_algorithm"])))
        elif leaf_pq or any(c["signature_post_quantum"] for c in chain):
            auth = "partial"
            findings.append(_finding(INFO, "Authentication", "Partially post-quantum certificate chain",
                                     "Leaf key %s, signed with %s. Some links are still classical."
                                     % (leaf["key_type"], leaf["signature_algorithm"])))
        else:
            auth = "classical"
            bits = " %d-bit" % leaf["key_bits"] if leaf.get("key_bits") else ""
            findings.append(_finding(INFO, "Authentication", "Classical certificate (%s%s)" % (leaf["key_type"], bits),
                                     "Signed with %s. A future quantum computer could forge this identity, but "
                                     "that needs a live attack at that time and cannot be applied retroactively "
                                     "to today's traffic. Publicly trusted CAs do not issue ML-DSA certificates "
                                     "yet, so this is expected for now." % leaf["signature_algorithm"]))
        if leaf["key_type"] == "RSA" and (leaf.get("key_bits") or 0) < 2048:
            findings.append(_finding(BAD, "Authentication", "RSA key below 2048 bits", "Breakable classically."))
        if "sha1" in leaf["signature_algorithm"].lower() or "md5" in leaf["signature_algorithm"].lower():
            findings.append(_finding(BAD, "Authentication", "Certificate signed with a broken hash",
                                     leaf["signature_algorithm"]))
        try:
            days = (datetime.fromisoformat(leaf["not_after"]) - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append(_finding(BAD, "Authentication", "Certificate expired", "Expired %d days ago." % -days))
            elif days < 14:
                findings.append(_finding(WARN, "Authentication", "Certificate expires in %d days" % days, ""))
        except (ValueError, KeyError):
            pass
    if cert.get("trusted") is False:
        findings.append(_finding(WARN, "Authentication", "Certificate not trusted by the scanner",
                                 cert.get("trust_error") or "Validation failed."))

    # ---------------- transport extras ----------------
    http = result.get("http") or {}
    if http.get("http3"):
        findings.append(_finding(INFO, "Transport", "HTTP/3 (QUIC) advertised",
                                 "This scan covers TLS over TCP. QUIC uses the same TLS 1.3 library on most "
                                 "stacks, so its group support is normally identical, but it was not probed."))
    if http and http.get("status") and not http.get("hsts"):
        findings.append(_finding(INFO, "Transport", "No HSTS header",
                                 "Without Strict-Transport-Security a network attacker can keep first visits "
                                 "on plain HTTP, bypassing TLS entirely."))

    # ---------------- grade ----------------
    modern_floor = not legacy and not weak and not broken
    fatal = bool(broken) or "SSL 3.0" in legacy or not (protocols.get("TLS 1.2") or protocols.get("TLS 1.3"))
    if fatal:
        grade = "F"
    elif kex == "pq":
        default_pq = default_kind in ("pq-hybrid", "pq")
        clean = modern_floor and default_pq and cert.get("trusted") is not False
        if clean and auth == "pq":
            grade = "A+"
        elif clean:
            grade = "A"
        else:
            grade = "B"
    elif protocols.get("TLS 1.3") and modern_floor:
        grade = "C"
    else:
        grade = "D"

    if grade == "A+":
        verdict, summary = "Quantum-safe", "Post-quantum key exchange and post-quantum authentication."
    elif kex == "pq" and grade in ("A", "B"):
        verdict = "Quantum-safe key exchange"
        summary = ("Confidentiality is protected against harvest-now-decrypt-later. "
                   "Authentication is still classical, like the rest of the public Web PKI."
                   if auth != "pq" else "Post-quantum key exchange and certificate, with configuration caveats.")
        if grade == "B":
            summary += " Configuration issues hold the grade back."
    elif grade == "F":
        verdict = "Insecure today"
        summary = "Broken against classical attackers; quantum readiness is moot until this is fixed."
    else:
        verdict = "Not quantum-safe"
        summary = "Key exchange is classical only: traffic recorded today is exposed to future quantum decryption."

    order = {BAD: 0, WARN: 1, GOOD: 2, INFO: 3}
    findings.sort(key=lambda f: order[f["severity"]])
    return {
        "grade": grade,
        "verdict": verdict,
        "summary": summary,
        "key_exchange": kex,
        "authentication": auth,
        "default_group": default_group,
        "findings": findings,
    }
