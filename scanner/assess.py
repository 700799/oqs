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


def _finish(grade, kex, auth, default_group, findings, pq_summary, classical_summary):
    if grade == "A+":
        verdict, summary = "Quantum-safe", "Post-quantum key exchange and post-quantum authentication."
    elif kex == "pq":
        verdict, summary = "Quantum-safe key exchange", pq_summary
        if grade == "B":
            summary += " Configuration issues hold the grade back."
    elif grade == "F":
        verdict = "Insecure today"
        summary = "Broken against classical attackers; quantum readiness is moot until this is fixed."
    else:
        verdict, summary = "Not quantum-safe", classical_summary
    order = {BAD: 0, WARN: 1, GOOD: 2, INFO: 3}
    findings.sort(key=lambda f: order[f["severity"]])
    return {"grade": grade, "verdict": verdict, "summary": summary, "key_exchange": kex,
            "authentication": auth, "default_group": default_group, "findings": findings}


def assess_ssh(result):
    """Grade an SSH server from its KEXINIT. Same scale as TLS."""
    ssh = result["ssh"]
    findings = []
    version = ssh.get("protocol_version", "")
    if "kex" not in ssh:
        findings.append(_finding(BAD, "Protocols", "SSH protocol 1 only",
                                 "SSH-1 has been broken for two decades. Banner: %s" % ssh.get("banner")))
        return _finish("F", "classical", "unknown", None, findings, "", "")
    if version == "1.99":
        findings.append(_finding(WARN, "Protocols", "Server still accepts SSH protocol 1",
                                 "The banner announces 1.99, meaning SSH-1 clients are accepted."))

    kex = ssh["kex"]
    pq = [k for k in kex if k["kind"] in ("pq-hybrid", "pq")]
    default = ssh.get("modern_client_kex")
    if pq:
        kex_state = "pq"
        findings.append(_finding(GOOD, "Key exchange", "Post-quantum key exchange supported",
                                 "Hybrid methods offered: %s. In SSH the client's preference decides, and "
                                 "OpenSSH has preferred post-quantum hybrids since 9.0, so current clients "
                                 "negotiate %s." % (", ".join(k["name"] for k in pq), default)))
        if not any("mlkem" in k["name"] for k in pq):
            findings.append(_finding(INFO, "Key exchange", "No ML-KEM method yet",
                                     "Only pre-standard hybrids are offered. They are considered sound, but "
                                     "mlkem768x25519-sha256 (OpenSSH 9.9+) is the NIST-standardised choice."))
    else:
        kex_state = "classical"
        findings.append(_finding(BAD, "Key exchange", "No post-quantum key exchange",
                                 "Only classical methods are offered (%s). Sessions recorded today, including "
                                 "anything typed or transferred, can be decrypted once a large quantum computer "
                                 "exists. OpenSSH 9.0 or later enables a hybrid by default."
                                 % ", ".join(k["name"] for k in kex[:6])))

    weak_kex = [k["name"] for k in kex if k["weak"]]
    weak_keys = [k["name"] for k in ssh["host_keys"] if k["weak"]]
    weak_ciphers = [c["name"] for c in ssh["ciphers"] if c["weak"]]
    weak_macs = [m["name"] for m in ssh["macs"] if m["weak"]]
    broken = [c["name"] for c in ssh["ciphers"] if c["weak"] in ("no encryption", "RC4")]
    broken += [m["name"] for m in ssh["macs"] if m["weak"] == "no integrity"]
    for label, names in (("key exchange methods", weak_kex), ("host key algorithms", weak_keys),
                         ("ciphers", weak_ciphers), ("MACs", weak_macs)):
        if names:
            findings.append(_finding(WARN, "Ciphers", "Weak %s accepted" % label, ", ".join(names)))
    if not ssh.get("strict_kex") and any("chacha20" in c["name"] or c["name"].endswith("-cbc") for c in ssh["ciphers"]):
        findings.append(_finding(INFO, "Protocols", "No strict key exchange",
                                 "The server does not announce kex-strict (the Terrapin, CVE-2023-48795, "
                                 "countermeasure) while offering affected ciphers."))

    strong = [c for c in ssh["ciphers"] if c["key_bits"] >= 256]
    if strong and len(strong) < len(ssh["ciphers"]):
        findings.append(_finding(INFO, "Ciphers", "128-bit symmetric ciphers also accepted",
                                 "Grover's algorithm halves effective key length; 256-bit ciphers are available."))
    elif not strong:
        findings.append(_finding(WARN, "Ciphers", "No 256-bit symmetric cipher available", ""))

    pq_keys = [k for k in ssh["host_keys"] if k["kind"] == "pq"]
    auth = "pq" if pq_keys and len(pq_keys) == len(ssh["host_keys"]) else "partial" if pq_keys else "classical"
    if auth == "classical":
        findings.append(_finding(INFO, "Authentication", "Classical host keys",
                                 "%s. No post-quantum host key type is standardised for SSH yet; forging a "
                                 "host key needs a live attack with a quantum computer and cannot be applied "
                                 "to recorded sessions." % ", ".join(k["name"] for k in ssh["host_keys"])))
    else:
        findings.append(_finding(GOOD, "Authentication", "Post-quantum host key offered",
                                 ", ".join(k["name"] for k in pq_keys)))

    weak_any = weak_kex or weak_keys or weak_ciphers or weak_macs or version == "1.99"
    if broken:
        grade = "F"
        findings.append(_finding(BAD, "Ciphers", "Broken algorithms accepted", ", ".join(broken)))
    elif kex_state == "pq":
        grade = "B" if weak_any else ("A+" if auth == "pq" else "A")
    else:
        grade = "D" if weak_any else "C"
    return _finish(grade, kex_state, auth, default, findings,
                   "Current OpenSSH clients negotiate a post-quantum hybrid; host keys are still classical.",
                   "Key exchange is classical only: sessions recorded today are exposed to future quantum decryption.")


def assess_ike(result):
    """Grade an IKEv2 gateway from its IKE_SA_INIT behaviour."""
    ike = result["ike"]
    findings = []
    if ike["ike_version"] != "IKEv2":
        findings.append(_finding(BAD, "Protocols", "Gateway answers with %s only" % ike["ike_version"],
                                 "IKEv1 is deprecated (RFC 9395) and has no post-quantum key exchange. "
                                 "Migrate to IKEv2 first."))
        return _finish("D", "classical", "unknown", None, findings, "", "IKEv1 has no post-quantum key exchange.")

    negotiated = ike.get("negotiated") or {}
    mlkem = [m["name"] for m in ike["mlkem"] if m["supported"]]
    groups = [g for g in ike["groups"] if g["supported"]]
    default = negotiated.get("group")
    if negotiated.get("additional_key_exchange"):
        default = "%s + %s" % (negotiated["group"], negotiated["additional_key_exchange"])

    if mlkem:
        kex_state = "pq"
        findings.append(_finding(GOOD, "Key exchange", "Post-quantum key exchange supported",
                                 "The gateway accepts %s as an additional key exchange (RFC 9370) on top of "
                                 "a classical group, a hybrid construction." % ", ".join(mlkem)))
        if negotiated.get("additional_key_exchange"):
            findings.append(_finding(GOOD, "Key exchange", "ML-KEM selected when offered",
                                     "Offered proposals with and without ML-KEM, the gateway chose %s." % default))
        else:
            findings.append(_finding(WARN, "Key exchange", "Gateway prefers a classical-only proposal",
                                     "ML-KEM is accepted when it is the only option, but with a free choice "
                                     "the gateway selected %s without it." % (default or "a classical group")))
    else:
        kex_state = "classical"
        findings.append(_finding(BAD, "Key exchange", "No post-quantum key exchange",
                                 "No ML-KEM additional key exchange was accepted; tunnels are keyed with "
                                 "classical %s only. VPN traffic recorded today can be decrypted once a large "
                                 "quantum computer exists." % (", ".join(g["name"] for g in groups) or "Diffie-Hellman")))
    if ike["ppk"]:
        findings.append(_finding(GOOD if not mlkem else INFO, "Key exchange", "Post-quantum preshared keys (PPK) supported",
                                 "The gateway announces RFC 8784 support. A PPK mixed into the key derivation "
                                 "protects tunnels against quantum attack even with classical Diffie-Hellman, "
                                 "but only for peers that are actually configured with one, which cannot be "
                                 "seen from outside."))
    if ike.get("rejection") and not negotiated:
        findings.append(_finding(INFO, "Protocols", "Broad proposal was rejected (%s)" % ike["rejection"],
                                 "The gateway answered but did not accept the scanner's general proposal; "
                                 "results come from narrower probes and may be incomplete."))

    weak_groups = [g["name"] for g in groups if g["weak"]]
    if weak_groups:
        findings.append(_finding(WARN, "Ciphers", "Weak Diffie-Hellman groups accepted: %s" % ", ".join(weak_groups),
                                 "Groups below 2048 bits are within reach of classical attackers (RFC 8247 "
                                 "says MUST NOT / SHOULD NOT)."))
    if ike["accepts_3des"]:
        findings.append(_finding(WARN, "Ciphers", "3DES accepted", "A 64-bit block cipher deprecated for IKEv2."))
    bits = negotiated.get("encryption_bits")
    if negotiated.get("encryption"):
        if bits and bits >= 256:
            findings.append(_finding(GOOD, "Ciphers", "256-bit encryption negotiated (%s)" % negotiated["encryption"],
                                     "Keeps ~128 bits of security against Grover's algorithm."))
        else:
            findings.append(_finding(INFO, "Ciphers", "Negotiated %s" % negotiated["encryption"],
                                     "Conservative profiles such as CNSA 2.0 require 256-bit keys."))
    findings.append(_finding(INFO, "Authentication", "Authentication method not visible",
                             "IKE peers authenticate inside the encrypted IKE_AUTH exchange, which an outside "
                             "scan cannot see." + (" The gateway requested a certificate." if ike["cert_auth_requested"] else "")))

    weak_any = bool(weak_groups) or ike["accepts_3des"]
    if kex_state == "pq":
        grade = "A" if negotiated.get("additional_key_exchange") and not weak_any else "B"
    else:
        grade = "D" if weak_any else "C"
    return _finish(grade, kex_state, "unknown", default, findings,
                   "The gateway negotiates ML-KEM alongside classical Diffie-Hellman for peers that offer it.",
                   "Key exchange is classical only: tunnel traffic recorded today is exposed to future "
                   "quantum decryption" + (" unless peers use PPKs." if ike["ppk"] else "."))
