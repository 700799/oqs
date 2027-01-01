"""Turn raw scan facts into a grade, a verdict and human-readable findings.

Grading scale (documented in README.md and on the site):

  A+  Post-quantum key exchange negotiated by default AND a post-quantum
      (or composite) certificate chain, with no legacy protocol baggage.
  A   Post-quantum key exchange negotiated by default with modern clients,
      over TCP and HTTP/3; only TLS 1.2+ and no weak ciphers or keys.
  B   Post-quantum key exchange is available, but something undermines it:
      legacy protocols/ciphers still enabled, an untrusted certificate, keys
      that are breakable classically, or current browsers do not get it
      (on every address, over HTTP/3, or when their request is split).
  C   No post-quantum key exchange (or only obsolete draft Kyber), but an
      otherwise modern TLS 1.3 configuration.
  D   No post-quantum key exchange and a dated configuration (no TLS 1.3,
      TLS 1.0/1.1 enabled, weak ciphers, or no forward secrecy).
  F   Broken today, quantum computer or not: SSL 3.0, no TLS 1.2+, or
      NULL/export/anonymous cipher suites, or RSA/DH keys under 1024 bits.
  ?   Not graded: something between the scanner and the server answered in
      its place, so the measurements describe that and not the server.

`answer` puts the same judgement as a plain yes, partly, no or unknown, and
`limits` says what a scan from outside cannot show.

Output is kept identical (keys, key order, strings) to src/assess.js.
"""

import re
from datetime import datetime, timezone

from . import advice

GOOD, INFO, WARN, BAD = "good", "info", "warn", "bad"
PQ_KINDS = ("pq-hybrid", "pq")


def _finding(severity, area, title, detail):
    return {"severity": severity, "area": area, "title": title, "detail": detail}


def _names(items):
    return ", ".join(i["name"] for i in items)


def _browser_view(result):
    """What current browsers get: measured with a browser's own ClientHello when the scan
    could do that (`client` is then set), otherwise what a client that offers every group
    gets. Returns (client or None, group name, is it post-quantum?)."""
    tls13, client = result.get("tls13") or {}, result.get("modern_client") or {}
    if client.get("large_hello"):
        return client, client.get("group"), client.get("kind") in PQ_KINDS
    return None, tls13.get("selected_pq_first"), tls13.get("selected_pq_first_kind") in PQ_KINDS


def _uneven_addresses(result):
    """Other addresses of the same name that treat browsers differently from the one scanned."""
    is_pq = _browser_view(result)[2]
    return [a for a in result.get("other_addresses") or [] if a["answered"] and (a["kind"] in PQ_KINDS) != is_pq]


def _pq_broken(client, handshake):
    """ML-KEM is offered, but every attempt to use it fails: then nobody is protected by it."""
    return handshake.get("verified") is False or bool(client and client["large_hello"] == "size")


def _weak_links(chain):
    """Certificates a classical attacker could forge: (key too short, broken hash).
    A root's own signature is not relied upon."""
    used = [c for i, c in enumerate(chain) if i == 0 or not c["self_signed"]]
    short = [c for c in used if (c["key_type"] == "RSA" and (c.get("key_bits") or 0) < 2048)
             or (c["key_type"].startswith("ECDSA") and c.get("key_bits") and c["key_bits"] < 224)]
    return short, [c for c in used if re.search("sha1|md5", c["signature_algorithm"], re.I)]


def assess(result):
    findings = []
    protocols = {p["id"]: p["supported"] for p in result.get("protocols", [])}
    tls13 = result.get("tls13") or {}
    tls12 = result.get("tls12") or {}
    groups = [g for g in tls13.get("groups", []) if g["supported"]]
    pq_groups = [g for g in groups if g["kind"] in PQ_KINDS]
    draft_groups = [g for g in groups if g["kind"] == "pq-draft"]
    client, default_group, default_pq = _browser_view(result)
    pq_handshake = tls13.get("pq_handshake") or {}
    pq_names = [g["name"] for g in pq_groups]
    best = max([0] + [_mlkem_level(g) for g in pq_names])
    # ML-KEM-512 as the only or the preferred parameter set holds the grade back.
    low_level = best == 512 or (default_pq and _mlkem_level(default_group) == 512)

    pq_broken = _pq_broken(client, pq_handshake)

    # ---------------- key exchange ----------------
    if pq_groups:
        kex = "pq"
        names = ", ".join(g["name"] for g in pq_groups)
        findings.append(_finding(GOOD, "Key exchange", "Post-quantum key exchange supported",
                                 "TLS 1.3 groups offering ML-KEM (FIPS 203): %s." % names))
        if default_pq and pq_broken:
            findings.append(_finding(INFO, "Key exchange", "Server chooses %s for modern clients" % default_group,
                                     "That protects no one until the key exchange completes; see the warnings."))
        elif default_pq:
            findings.append(_finding(GOOD, "Key exchange", "Modern clients get %s" % default_group,
                                     "When a client lists post-quantum groups first (as current Chrome, Firefox, "
                                     "Edge and Safari do), the server selects %s. That protects their traffic from being "
                                     "recorded today and decrypted later by a quantum computer. Clients without ML-KEM do "
                                     "not get this." % default_group))
        elif client and not client.get("error") and not any(g["name"] == "X25519MLKEM768" for g in pq_groups):
            findings.append(_finding(WARN, "Key exchange", "Current browsers get a classical key exchange",
                                     "The server supports ML-KEM only through %s, which browsers do not offer. They "
                                     "offer X25519MLKEM768 and end up with %s."
                                     % (names, default_group or client.get("version"))))
        elif not (client and client.get("error")):
            findings.append(_finding(WARN, "Key exchange", "Server prefers a classical group",
                                     "ML-KEM is supported, but the server chose %s even when post-quantum groups "
                                     "were listed first." % (default_group or "a classical group")))
        if tls13.get("pq_enforced"):
            findings.append(_finding(GOOD, "Key exchange", "Server enforces post-quantum preference",
                                     "Even when the client ranks classical groups first, the server picks %s."
                                     % tls13.get("selected_classical_first")))
        elif default_pq:
            findings.append(_finding(INFO, "Key exchange", "Group choice follows the client's order",
                                     "A client that lists classical groups first gets %s. Fine for browsers, "
                                     "which rank ML-KEM hybrids first." % tls13.get("selected_classical_first")))
        if all(g["kind"] == "pq" for g in pq_groups):
            findings.append(_finding(INFO, "Key exchange", "Pure ML-KEM only, no hybrid",
                                     "Hybrids keep a classical safety net in case ML-KEM is ever weakened; "
                                     "most guidance (IETF, BSI, ANSSI) currently recommends hybrids."))
        strongest = ", ".join(g for g in pq_names if _mlkem_level(g) == best)
        if best == 512:
            findings.append(_finding(WARN, "Key exchange", "Only ML-KEM-512 is offered",
                                     "ML-KEM-512 is NIST security category 1, the thinnest margin of the three "
                                     "parameter sets. NIST recommends ML-KEM-768 as the default and CNSA 2.0 "
                                     "requires ML-KEM-1024."))
        elif low_level:
            findings.append(_finding(WARN, "Key exchange", "Server prefers ML-KEM-512",
                                     "Stronger groups are supported (%s), but modern clients get %s, which is NIST "
                                     "security category 1."
                                     % (", ".join(g for g in pq_names if _mlkem_level(g) > 512), default_group)))
        else:
            findings.append(_finding(INFO, "Key exchange",
                                     "Key exchange strength: ML-KEM-%d (NIST category %d)" % (best, CATEGORY[best]),
                                     "Strongest group offered: %s.%s" % (
                                         strongest, " Chosen for modern clients: %s." % default_group
                                         if default_pq else "")))
        if pq_handshake.get("verified") is True:
            also = [g for g in pq_groups if g.get("verified") is True and g["name"] != pq_handshake.get("group")]
            findings.append(_finding(GOOD, "Key exchange",
                                     "Post-quantum handshake verified with %s" % pq_handshake.get("group"),
                                     "The scanner completed a real ML-KEM key exchange with the server and decrypted "
                                     "its reply, so the support is working and not merely advertised."
                                     + (" Also verified: %s." % _names(also) if also else "")))
        elif pq_handshake.get("verified") is False:
            findings.append(_finding(WARN, "Key exchange",
                                     "Post-quantum handshake with %s failed" % pq_handshake.get("group"),
                                     "The server names this group, but the key exchange could not be completed (%s) "
                                     "while a classical handshake worked. Clients offering ML-KEM may fail to "
                                     "connect or fall back." % pq_handshake.get("error")))
        failing = [g for g in pq_groups if g.get("verified") is False and g["name"] != pq_handshake.get("group")]
        if failing:
            findings.append(_finding(WARN, "Key exchange", "Advertised but not working: %s" % _names(failing),
                                     "The server names these groups, but the key exchange with them could not be "
                                     "completed. Clients that choose one fail to connect."))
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

    if client and client.get("error") and not client.get("group"):
        findings.append(_finding(WARN, "Key exchange", "Current browsers cannot connect",
                                 "The server refused a ClientHello like the one browsers send (%s). %s" % (
                                     client["error"],
                                     "It refuses other clients too: most often it has no certificate for this name."
                                     if re.search("internal_error|unrecognized_name", client["error"]) else
                                     "It needs a key exchange group, cipher suite or certificate type that they do "
                                     "not offer.")))
    if client and client["large_hello"] == "split":
        findings.append(_finding(WARN, "Key exchange", "Breaks when the ClientHello arrives in pieces",
                                 "A post-quantum key share makes the first message larger than one network packet. "
                                 "This server, or a device in front of it, reads only the first piece, so current "
                                 "browsers can fail to connect (tldr.fail)."))
    elif client and client["large_hello"] == "size":
        findings.append(_finding(WARN, "Key exchange", "Rejects a ClientHello with an ML-KEM key share",
                                 "The same request works without the key share. The server, or a device in front of "
                                 "it, drops large messages. Current browsers send this key share to every site and "
                                 "can fail to connect."))
    uneven = _uneven_addresses(result)
    if uneven:
        findings.append(_finding(WARN, "Key exchange", "Server addresses are set up differently",
                                 "%s gives current browsers %s, but %s. Which one a visitor reaches depends on "
                                 "their network." % (result.get("address"), default_group or "no TLS 1.3 group", ", ".join(
                                     "%s gives %s" % (a["address"], a["group"] or "no TLS 1.3 group") for a in uneven))))
    if result.get("key_reuse"):
        findings.append(_finding(WARN, "Key exchange", "Key exchange keys are reused",
                                 "The server sent the same Diffie-Hellman public key on more than one connection. It "
                                 "should be thrown away after each: whoever breaks a reused key can read every "
                                 "session that used it."))

    # ---------------- legacy protocols ----------------
    legacy = [v for v in ("SSL 3.0", "TLS 1.0", "TLS 1.1") if protocols.get(v)]
    if legacy:
        findings.append(_finding(BAD if "SSL 3.0" in legacy else WARN, "Protocols",
                                 "Deprecated protocols enabled: %s" % ", ".join(legacy),
                                 "These versions are formally deprecated (RFC 8996 / RFC 7568) and can never "
                                 "negotiate post-quantum key exchange."))
    if protocols.get("TLS 1.2") and pq_groups:
        findings.append(_finding(INFO, "Protocols", "TLS 1.2 fallback is classical-only",
                                 "Clients that cannot speak TLS 1.3 still connect with classical ECDHE/RSA."
                                 + ("" if tls12.get("downgrade_marker") is False else " TLS 1.3's downgrade "
                                    "protection stops an attacker forcing this on modern clients.")))
    if protocols.get("TLS 1.3") and tls12.get("downgrade_marker") is False:
        findings.append(_finding(WARN, "Protocols", "Downgrade protection is missing",
                                 "When a TLS 1.3 server answers with TLS 1.2 it must mark the reply (RFC 8446 section "
                                 "4.1.3), so that a client can tell when an attacker removed TLS 1.3 from the "
                                 "negotiation. This server does not."))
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
                                 "The certificate key itself protects the session key: anyone who later breaks it "
                                 "(Shor's algorithm) can decrypt every recorded session. " + ", ".join(no_fs[:6])
                                 + (" ..." if len(no_fs) > 6 else "")))
    dh_bits = tls12.get("dh_bits") or 0
    small_dh = 0 < dh_bits < 2048
    if small_dh:
        findings.append(_finding(BAD if dh_bits < 1024 else WARN, "Ciphers",
                                 "Small Diffie-Hellman group (%d bits)" % dh_bits,
                                 "Finite-field DH below 2048 bits is weak even against classical attackers."))
    if "secp192r1" in tls12.get("curves", []):
        findings.append(_finding(WARN, "Ciphers", "Small elliptic curve accepted (secp192r1)",
                                 "About 96 bits of security against classical attackers."))
    if (tls12.get("kex_signature") or "").endswith("sha1"):
        findings.append(_finding(WARN, "Ciphers", "TLS 1.2 key exchange signed with SHA-1 (%s)" % tls12["kex_signature"],
                                 "SHA-1 collisions are practical. The server chose it although stronger hashes were "
                                 "offered first."))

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
    short_keys, bad_hash = _weak_links(chain)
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
                                     "Leaf key %s, signed with %s. Still classical: %s."
                                     % (leaf["key_type"], leaf["signature_algorithm"],
                                        "; ".join(_describe_link(c, chain) for c in chain if not _link_is_pq(c)))))
        else:
            auth = "classical"
            bits = " %d-bit" % leaf["key_bits"] if leaf.get("key_bits") else ""
            findings.append(_finding(INFO, "Authentication", "Classical certificate (%s%s)" % (leaf["key_type"], bits),
                                     "Signed with %s. A future quantum computer could forge this identity, but "
                                     "that needs a live attack at that time and cannot be applied retroactively "
                                     "to today's traffic. Post-quantum certificates are still at the trial "
                                     "stage in the public Web PKI, so this is expected for now." % leaf["signature_algorithm"]))
        if short_keys:
            findings.append(_finding(BAD, "Authentication", "RSA key below 2048 bits"
                                     if leaf in short_keys and leaf["key_type"] == "RSA" else "Certificate key too short",
                                     "Breakable classically: %s." % "; ".join(
                                         "%s, %d bits" % (_describe_link(c, chain), c.get("key_bits") or 0)
                                         for c in short_keys)))
        if bad_hash:
            findings.append(_finding(BAD, "Authentication", "Certificate signed with a broken hash",
                                     "%s." % "; ".join(_describe_link(c, chain) for c in bad_hash)))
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
    h3 = result.get("http3") or {}
    h3_classical = bool(h3.get("group")) and h3.get("kind") not in PQ_KINDS
    if h3_classical and default_pq:
        findings.append(_finding(WARN, "Transport", "Post-quantum protection is lost over HTTP/3",
                                 "Browsers get %s over TCP, but the HTTP/3 (QUIC) endpoint the site sends them to "
                                 "picks %s. Once a browser switches to HTTP/3, its traffic can be recorded and "
                                 "decrypted later." % (default_group, h3["group"])))
    elif h3.get("group"):
        findings.append(_finding(INFO if h3_classical else GOOD, "Transport", "HTTP/3 (QUIC) uses %s" % h3["group"],
                                 "Asked over UDP with the groups current browsers offer."))
    elif http.get("http3"):
        findings.append(_finding(INFO, "Transport", "HTTP/3 (QUIC) advertised but not checked",
                                 ("The QUIC endpoint gave no usable answer (%s). " % h3["error"] if h3.get("error")
                                  else "It was not probed. ")
                                 + "Its key exchange can differ from the one over TCP."))
    if http and http.get("status") and not http.get("hsts"):
        findings.append(_finding(INFO, "Transport", "No HSTS header",
                                 "Without Strict-Transport-Security a network attacker can keep first visits "
                                 "on plain HTTP, bypassing TLS entirely."))

    # ---------------- grade ----------------
    # Keys that fall to classical attackers make the quantum question moot; under 1024 bits they fall today.
    tiny_keys = 0 < dh_bits < 1024 or any(c["key_type"] == "RSA" and c.get("key_bits") and c["key_bits"] < 1024
                                          for c in short_keys)
    no_forward_secrecy = bool(suites12) and len(no_fs) == len(suites12)
    modern_floor = not (legacy or weak or broken or small_dh or short_keys or bad_hash or no_forward_secrecy)
    reaches_browsers = (default_pq and not h3_classical and not uneven
                        and not (client and client["large_hello"] in ("split", "size")))
    fatal = bool(broken) or "SSL 3.0" in legacy or tiny_keys or not (protocols.get("TLS 1.2") or protocols.get("TLS 1.3"))
    if fatal:
        grade = "F"
    elif kex == "pq":
        clean = (modern_floor and reaches_browsers and cert.get("trusted") is not False
                 and pq_handshake.get("verified") is not False and not low_level)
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

    gap = None
    if kex == "pq":
        if pq_broken:
            gap = ("Post-quantum key exchange is offered but does not complete: clients fail to connect or fall back "
                   "to a classical one.")
        elif not default_pq and client and client.get("error"):
            gap = "Post-quantum key exchange is supported, but current browsers cannot connect."
        elif not default_pq:
            gap = ("Post-quantum key exchange is supported, but current browsers get a classical one: their traffic "
                   "recorded today is exposed to future quantum decryption.")
        elif h3_classical or uneven:
            gap = "Post-quantum key exchange works on the main address, but some browser connections stay classical."
    if grade == "A+":
        verdict, summary = "Quantum-safe", "Post-quantum key exchange and post-quantum authentication."
    elif gap and grade != "F":
        verdict, summary = "Partly quantum-safe", gap
    elif kex == "pq" and grade in ("A", "B"):
        verdict = "Quantum-safe key exchange"
        summary = ("Up-to-date clients get %s, which protects their traffic even if it is recorded today. "
                   "Older ones may not. The certificate is not quantum-safe yet, which is normal today." % default_group
                   if auth != "pq" else "Post-quantum key exchange and certificate, with configuration caveats.")
        if grade == "B":
            summary += " Other settings hold the grade back."
    elif grade == "F":
        verdict = "Insecure today"
        summary = "Some connections can be broken today, without a quantum computer. Fix that first."
    else:
        verdict = "Not quantum-safe"
        summary = ("Every connection uses a classical key exchange, so traffic recorded today could be decrypted later "
                   "by a quantum computer.")

    order = {BAD: 0, WARN: 1, GOOD: 2, INFO: 3}
    findings.sort(key=lambda f: order[f["severity"]])
    assessment = {
        "grade": grade,
        "verdict": verdict,
        "summary": summary,
        "key_exchange": kex,
        "authentication": auth,
        "default_group": default_group,
        "findings": findings,
    }
    # Nothing to add when ML-KEM reaches browsers, or when the trouble is not the choice of groups.
    missing = kex != "pq" or not (default_pq or (client and client.get("error")))
    assessment["advice"] = advice.tls(result, protocols.get("TLS 1.3")) if missing else None
    assessment["features"] = tls_features(result, assessment)
    assessment["answer"] = _answer(verdict, kex == "pq" and not gap,
                                   "current browsers" if http.get("status") else "current clients")
    assessment["limits"] = _tls_limits(result)
    if cert.get("interception"):
        _not_measured(assessment, cert["interception"])
    return assessment


def _answer(verdict, works, who):
    """The verdict as a plain answer to "is it quantum-safe?". `works`: those who ask get ML-KEM."""
    if verdict == "Quantum-safe":
        return {"value": "yes", "text": "Yes"}
    if verdict == "Quantum-safe key exchange":
        return {"value": "yes", "text": "Yes, for %s" % who}
    if verdict == "Partly quantum-safe":
        return {"value": "partly", "text": "Partly"}
    if verdict == "Not quantum-safe":
        return {"value": "no", "text": "No"}
    if works:
        return {"value": "partly", "text": "Partly, and insecure today"}
    return {"value": "no", "text": "No, and insecure today"}


def _not_measured(assessment, interception):
    """Something else answered for the server: keep the facts, but do not judge the server by them."""
    product = interception["product"]
    assessment["grade"] = "?"
    assessment["verdict"] = "Not measured"
    assessment["summary"] = ("%s %s instead of the site, so this result says nothing about the site itself."
                             % (product or "Something between the scanner and the site",
                                "answered" if product else "seems to have answered"))
    assessment["answer"] = {"value": "unknown", "text": "Can't tell"}
    assessment["advice"] = None
    assessment["findings"].insert(0, _finding(
        WARN, "Authentication", "The connection was %sintercepted" % ("" if product else "probably "),
        'The certificate was issued by "%s" and carries no proof of being in the public logs that browsers require of '
        "every public certificate authority. Company networks, antivirus programs and proxies do this to read encrypted "
        "traffic. Scan again from another network. If the site is meant to use a certificate authority of its own, the "
        "command-line scanner accepts that with --own-ca." % interception["issuer"]))


# Services that answer visitors on behalf of a server behind them, as named by scan.fingerprint_stack.
FRONTS = ("Cloudflare", "Amazon CloudFront", "Fastly", "Akamai", "Vercel", "Netlify", "Azure Front Door",
          "AWS Elastic Load Balancing", "Google Front End", "Fly.io", "Varnish")


def _tls_limits(result):
    """What a scan of this server cannot show, however good the grade."""
    stack = (result.get("http") or {}).get("stack") or []
    front = next((name for name in FRONTS if name in stack), None)
    return [
        "%s answers visitors for this site. Its own connection to the server behind it cannot be seen from outside, and "
        "may not be quantum-safe." % front if front else
        "If a proxy or load balancer answers here, its connection to the servers behind it cannot be seen from outside.",
        "Only this one address was checked. Other names of the same organisation, such as www, login, API and mail "
        "servers, can be set up differently.",
    ] + (["The scan stopped before its last checks, so some old protocols and weak ciphers may be missing from this "
          "result."] if result.get("truncated") else [])


SSH_SCOPE = ("current SSH clients", ["Each session is only as safe as the client: older SSH programs fall back to a "
                                     "classical key exchange."])
IKE_SCOPE = ("VPN clients that support it", ["Only the first messages were exchanged. Whether real tunnels use ML-KEM "
                                             "depends on the settings at both ends."])


def _finish(grade, kex, auth, default_group, findings, pq_summary, classical_summary, scope, gap=None):
    if grade == "A+":
        verdict, summary = "Quantum-safe", "Post-quantum key exchange and post-quantum authentication."
    elif grade == "F":
        verdict = "Insecure today"
        summary = "Some connections can be broken today, without a quantum computer. Fix that first."
    elif gap:
        verdict, summary = "Partly quantum-safe", gap
    elif kex == "pq":
        verdict, summary = "Quantum-safe key exchange", pq_summary
        if grade == "B":
            summary += " Other settings hold the grade back."
    else:
        verdict, summary = "Not quantum-safe", classical_summary
    order = {BAD: 0, WARN: 1, GOOD: 2, INFO: 3}
    findings.sort(key=lambda f: order[f["severity"]])
    return {"grade": grade, "verdict": verdict, "summary": summary, "key_exchange": kex,
            "authentication": auth, "default_group": default_group, "findings": findings,
            "answer": _answer(verdict, kex == "pq" and not gap, scope[0]), "limits": scope[1]}


def assess_ssh(result):
    assessment = _assess_ssh(result)
    assessment["advice"] = None if assessment["key_exchange"] == "pq" else advice.ssh(result)
    assessment["features"] = ssh_features(result, assessment)
    return assessment


def _assess_ssh(result):
    """Grade an SSH server from its KEXINIT. Same scale as TLS."""
    ssh = result["ssh"]
    findings = []
    version = ssh.get("protocol_version", "")
    if "kex" not in ssh:
        findings.append(_finding(BAD, "Protocols", "SSH protocol 1 only",
                                 "SSH-1 has been broken for two decades. Banner: %s" % ssh.get("banner")))
        return _finish("F", "classical", "unknown", None, findings, "", "", SSH_SCOPE)
    if version == "1.99":
        findings.append(_finding(WARN, "Protocols", "Server still accepts SSH protocol 1",
                                 "The banner announces 1.99, meaning SSH-1 clients are accepted."))

    kex = ssh["kex"]
    pq = [k for k in kex if k["kind"] in PQ_KINDS]
    default = ssh.get("modern_client_kex")
    handshake = ssh.get("pq_handshake") or {}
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
        if handshake.get("verified") is True:
            findings.append(_finding(GOOD, "Key exchange",
                                     "Post-quantum handshake verified with %s" % handshake["method"],
                                     "The scanner completed a real ML-KEM key exchange, and the server signed the "
                                     "result with its %s host key. The support is working and not merely advertised."
                                     % handshake["host_key"]))
        elif handshake.get("verified") is False:
            findings.append(_finding(WARN, "Key exchange", "Post-quantum handshake with %s failed" % handshake["method"],
                                     "The server offers this method, but the key exchange could not be completed (%s). "
                                     "Current OpenSSH clients choose it and may fail to connect." % handshake["error"]))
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
                                 "%s. OpenSSH 10.6 added a post-quantum type (ssh-mldsa44-ed25519). This is less "
                                 "urgent than key exchange: forging a host key needs a live attack with a quantum "
                                 "computer and cannot be applied to recorded sessions." % ", ".join(k["name"] for k in ssh["host_keys"])))
    else:
        findings.append(_finding(GOOD, "Authentication", "Post-quantum host key offered",
                                 ", ".join(k["name"] for k in pq_keys)))

    short_key = handshake.get("host_key") == "ssh-rsa" and handshake["host_key_bits"] < 2048
    if short_key:
        findings.append(_finding(BAD, "Authentication", "RSA host key below 2048 bits (%d)" % handshake["host_key_bits"],
                                 "Breakable classically."))
    weak_any = weak_kex or weak_keys or weak_ciphers or weak_macs or version == "1.99" or short_key
    if broken:
        grade = "F"
        findings.append(_finding(BAD, "Ciphers", "Broken algorithms accepted", ", ".join(broken)))
    elif kex_state == "pq":
        grade = "B" if weak_any or handshake.get("verified") is False else ("A+" if auth == "pq" else "A")
    else:
        grade = "D" if weak_any else "C"
    return _finish(grade, kex_state, auth, default, findings,
                   "Current OpenSSH clients get a post-quantum key exchange. Older clients may not. The host keys are "
                   "not quantum-safe yet, which is normal today.",
                   "Every session uses a classical key exchange, so a session recorded today could be decrypted later "
                   "by a quantum computer.", SSH_SCOPE,
                   "Post-quantum key exchange is offered but does not complete: current OpenSSH clients choose it and "
                   "may fail to connect." if pq and handshake.get("verified") is False else None)


def assess_ike(result):
    assessment = _assess_ike(result)
    assessment["advice"] = None if assessment["key_exchange"] == "pq" else advice.ike(result)
    assessment["features"] = ike_features(result, assessment)
    return assessment


def _assess_ike(result):
    """Grade an IKEv2 gateway from its IKE_SA_INIT behaviour."""
    ike = result["ike"]
    findings = []
    if ike["ike_version"] != "IKEv2":
        findings.append(_finding(BAD, "Protocols", "Gateway answers with %s only" % ike["ike_version"],
                                 "IKEv1 is deprecated (RFC 9395) and has no post-quantum key exchange. "
                                 "Migrate to IKEv2 first."))
        return _finish("D", "classical", "unknown", None, findings, "",
                       "IKEv1 has no post-quantum key exchange.", IKE_SCOPE)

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
                                 "Groups below 2048 bits are within reach of classical attackers, and groups 22 to 24 "
                                 "come from untrusted parameters (RFC 8247 says MUST NOT / SHOULD NOT)."))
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
                   "The gateway adds ML-KEM for VPN clients that ask for it. Clients that do not ask still get a "
                   "classical key exchange.",
                   "The key exchange is classical only, so tunnel traffic recorded today could be decrypted later by a "
                   "quantum computer" + (", unless the peers use post-quantum preshared keys." if ike["ppk"] else "."),
                   IKE_SCOPE)


# --------------------------------------------------------------------------
# Quantum-safe feature checklist: what each feature is, what it does, and
# whether this server has it. Shown as its own table on every result.
# --------------------------------------------------------------------------

YES, NO, PARTIAL, UNKNOWN = "yes", "no", "partial", "unknown"

WHAT = {
    "pq_kex": "Agrees the session's secret key using ML-KEM (FIPS 203), a lattice-based method that Shor's "
              "algorithm cannot break. This is what stops \"harvest now, decrypt later\": traffic recorded "
              "today stays unreadable even to a future quantum computer.",
    "hybrid": "Runs a classical key exchange (such as X25519) and a post-quantum one together and mixes both "
              "results into the key. An attacker has to break both, so the connection is never weaker than "
              "today's, even if a flaw is later found in the newer algorithm.",
    "pq_default": "The server picks the post-quantum group whenever the client offers one, so current "
                  "browsers get quantum-safe key exchange automatically instead of only on request.",
    "large_hello": "A post-quantum key share makes the first message of a connection larger than one network "
                   "packet. Some servers and firewalls read only the first packet or drop large messages, and then "
                   "current browsers fail to connect, whether or not the server supports ML-KEM.",
    "http3_pq": "Browsers move to HTTP/3 when a site offers it. That runs over QUIC, often in separate software "
                "with its own settings, so a site can be quantum-safe over TCP and not over HTTP/3.",
    "tls13": "The only TLS version that can carry ML-KEM. It also removes key exchanges without forward "
             "secrecy and protects the negotiation itself against downgrade attacks.",
    "forward_secrecy": "Uses a fresh, throw-away key pair for every session. Stealing or later breaking the "
                       "server's long-term key does not unlock past sessions; an attacker must attack each "
                       "recorded session separately.",
    "pq_auth": "Proves the server's identity with a signature a quantum computer cannot forge: ML-DSA "
               "(FIPS 204) or SLH-DSA (FIPS 205). Without it, a future quantum attacker could impersonate "
               "the server, but only in a live attack, not against recorded traffic.",
    "sym256": "Encrypts the data with 256-bit keys (AES-256 or ChaCha20). Grover's algorithm at most halves "
              "the effective key length, so 256-bit keys keep about 128 bits of security against a quantum "
              "attacker.",
    "hash384": "Uses SHA-384 for the handshake transcript and key derivation, keeping a wide margin against "
               "quantum collision and preimage searches. Required by the CNSA 2.0 profile.",
    "mlkem_level": "ML-KEM comes in three sizes. ML-KEM-512 is NIST security category 1 (comparable to AES-128), "
                   "ML-KEM-768 is category 3 (AES-192) and the recommended default, ML-KEM-1024 is category 5 (AES-256). "
                   "Larger sets cost more bytes per handshake and give more margin if lattice attacks improve.",
    "cnsa2": "CNSA 2.0 is the US profile for national security systems. For key exchange it requires ML-KEM-1024, "
             "together with AES-256 and SHA-384. Most public sites do not need it; ML-KEM-768 is the general "
             "recommendation.",
    "ssh_pq_kex": "Agrees the session key with a post-quantum hybrid (ML-KEM-768 or Streamlined NTRU Prime "
                  "combined with X25519). Protects recorded SSH sessions, including passwords and file "
                  "transfers, from later quantum decryption.",
    "ssh_mlkem": "The NIST-standardised hybrid, mlkem768x25519-sha256, default in OpenSSH 10. Preferred "
                 "where compliance requires FIPS-approved algorithms.",
    "ssh_pq_hostkey": "Identifies the server with a host key a quantum computer cannot forge. OpenSSH 10.6 added "
                      "the first such type (ML-DSA-44 combined with Ed25519), so its absence is still normal.",
    "ike_addke": "Adds an ML-KEM exchange on top of the classical Diffie-Hellman when the tunnel is set up "
                 "(RFC 9370). The tunnel keys depend on both, so recorded VPN traffic stays safe from a "
                 "future quantum computer.",
    "ike_intermediate": "An extra IKEv2 message exchange (RFC 9242) that carries post-quantum public keys, "
                        "which are too large for the first packet. A prerequisite for ML-KEM in IKEv2.",
    "ike_ppk": "Mixes a pre-shared secret into the tunnel keys (RFC 8784). Even with classical "
               "Diffie-Hellman, an attacker without that secret cannot derive the keys, quantum computer or "
               "not. Only protects peers that are actually configured with one.",
}


def _feature(key, name, status, detail):
    return {"id": key, "name": name, "status": status, "detail": detail, "what": WHAT[key]}


def tls_features(result, assessment):
    protocols = {p["id"]: p["supported"] for p in result.get("protocols", [])}
    tls13 = result.get("tls13") or {}
    tls12 = result.get("tls12") or {}
    groups = [g for g in tls13.get("groups", []) if g["supported"]]
    pq = [g["name"] for g in groups if g["kind"] in PQ_KINDS]
    hybrids = [g["name"] for g in groups if g["kind"] == "pq-hybrid"]
    client, default_group, default_pq = _browser_view(result)
    pq_handshake = tls13.get("pq_handshake") or {}
    pq_broken = _pq_broken(client, pq_handshake)

    def outcome(value):
        return [g["name"] for g in groups if g["name"] in pq and (g.get("verified") is value or (
            pq_handshake.get("verified") is value and g["name"] == pq_handshake.get("group")))]

    working, failing = outcome(True), outcome(False)
    h3, uneven = result.get("http3") or {}, _uneven_addresses(result)
    hello = client["large_hello"] if client else None
    suites13, suites12 = tls13.get("ciphers", []), tls12.get("ciphers", [])
    suites = suites13 + suites12
    out = [
        _feature("pq_kex", "Post-quantum key exchange (ML-KEM)",
                 NO if not pq else PARTIAL if failing else YES,
                 "No ML-KEM group accepted." if not pq else ", ".join(pq)
                 + (". Verified by a completed handshake with %s." % ", ".join(working) if working else "")
                 + (". The handshake with %s failed." % ", ".join(failing) if failing else "")),
        _feature("hybrid", "Hybrid key exchange", YES if hybrids else NO,
                 ", ".join(hybrids) if hybrids else ("Only pure ML-KEM is offered." if pq else "Not available.")),
        _feature("pq_default", "Post-quantum by default",
                 NO if not default_pq else YES if tls13.get("pq_enforced") and not uneven and not pq_broken else PARTIAL,
                 ("Chosen, but the key exchange does not complete." if pq_broken
                  else "Not on every address: %s does not offer it." % ", ".join(a["address"] for a in uneven) if uneven
                  else "Chosen even when the client ranks classical groups first." if tls13.get("pq_enforced")
                  else "Chosen when the client lists it first, as browsers do.") if default_pq
                 else "Not available." if not pq
                 else "Supported, but current browsers cannot connect." if client and client.get("error")
                 else "Supported, but current browsers get %s." % (default_group or (client or {}).get("version"))),
        _feature("large_hello", "Accepts post-quantum sized requests",
                 {"ok": YES, "split": PARTIAL, "size": NO}.get(hello, UNKNOWN),
                 {"ok": "A browser-sized ClientHello sent in two pieces was read correctly.",
                  "split": "Only when the request arrives in one piece.",
                  "size": "A ClientHello with an ML-KEM key share is dropped."}.get(hello, "Not tested.")),
    ]
    if (result.get("http") or {}).get("http3"):
        out.append(_feature("http3_pq", "Post-quantum over HTTP/3",
                            UNKNOWN if not h3.get("group") else YES if h3["kind"] in PQ_KINDS else NO,
                            "The QUIC endpoint picks %s." % h3["group"] if h3.get("group")
                            else "Advertised, but not checked%s." % (" (%s)" % h3["error"] if h3.get("error") else "")))
    out += [
        _feature("tls13", "TLS 1.3", YES if protocols.get("TLS 1.3") else NO,
                 "Enabled." if protocols.get("TLS 1.3") else "Not enabled; ML-KEM cannot be negotiated."),
    ]
    no_fs = [c["name"] for c in suites12 if not c["forward_secrecy"]]
    has_fs = bool(suites13) or any(c["forward_secrecy"] for c in suites12)
    out.append(_feature("forward_secrecy", "Forward secrecy",
                        NO if not has_fs else PARTIAL if no_fs or result.get("key_reuse") else YES,
                        "Not available." if not has_fs
                        else "Weakened: the server uses the same key for more than one connection."
                        if result.get("key_reuse")
                        else "%d cipher suite(s) without it are still accepted." % len(no_fs) if no_fs
                        else "Every accepted cipher suite provides it."))
    auth = assessment["authentication"]
    chain = [c for c in (result.get("certificate") or {}).get("chain", []) if "error" not in c]
    leaf = chain[0] if chain else None
    out.append(_feature("pq_auth", "Post-quantum certificate (ML-DSA / SLH-DSA)",
                        {"pq": YES, "partial": PARTIAL, "classical": NO}.get(auth, UNKNOWN),
                        _chain_summary(chain) if leaf else "Certificate could not be read."))
    strong = [c for c in suites if c["key_bits"] >= 256]
    out.append(_feature("sym256", "256-bit symmetric encryption",
                        (YES if len(strong) == len(suites) else PARTIAL) if strong else NO,
                        "All accepted ciphers use 256-bit keys." if strong and len(strong) == len(suites)
                        else "Available; 128-bit ciphers are accepted too." if strong else "Not available."))
    sha384 = [c["name"] for c in suites if c["name"].endswith("SHA384")]
    out.append(_feature("hash384", "SHA-384 handshake hashing", YES if sha384 else NO,
                        "Available (%s)." % sha384[0] if sha384 else "Only SHA-256 based suites."))
    best = max([0] + [_mlkem_level(g) for g in pq])
    chosen = _mlkem_level(default_group) if default_pq else 0
    # CNSA 2.0 clients are not browsers: they offer ML-KEM-1024, so ask what a client offering every group gets.
    top = _mlkem_level(tls13.get("selected_pq_first")) if tls13.get("selected_pq_first_kind") in PQ_KINDS else 0
    out.append(_feature("mlkem_level", "ML-KEM security level",
                        NO if not best else PARTIAL if 512 in (best, chosen) else YES,
                        "No ML-KEM group accepted." if not best
                        else "Strongest offered: ML-KEM-%d (NIST category %d).%s" % (
                            best, CATEGORY[best], " Chosen for modern clients: %s (category %d)."
                            % (default_group, CATEGORY[chosen]) if default_pq else "")))
    aes256sha384 = any(c["name"] == "TLS_AES_256_GCM_SHA384" for c in suites13)
    out.append(_feature("cnsa2", "CNSA 2.0 key exchange (ML-KEM-1024)",
                        NO if best != 1024 else YES if top == 1024 and aes256sha384 else PARTIAL,
                        "No ML-KEM-1024 group accepted." if best != 1024
                        else "ML-KEM-1024 is accepted, but a client that offers every group gets %s."
                        % tls13.get("selected_pq_first") if top != 1024
                        else "ML-KEM-1024 is preferred, with AES-256 and SHA-384. Certificates are not part of this line."
                        if aes256sha384 else "ML-KEM-1024 is preferred, but TLS_AES_256_GCM_SHA384 is not accepted."))
    return out


def ssh_features(result, assessment):
    ssh = result["ssh"]
    kex = ssh.get("kex", [])
    pq = [k["name"] for k in kex if k["kind"] in PQ_KINDS]
    mlkem = [k["name"] for k in kex if "mlkem" in k["name"]]
    handshake = ssh.get("pq_handshake") or {}
    pq_keys = [k["name"] for k in ssh.get("host_keys", []) if k["kind"] == "pq"]
    ciphers = ssh.get("ciphers", [])
    strong = [c for c in ciphers if c["key_bits"] >= 256]
    return [
        _feature("ssh_pq_kex", "Post-quantum hybrid key exchange",
                 NO if not pq else PARTIAL if handshake.get("verified") is False else YES,
                 "Only classical methods are offered." if not pq else ", ".join(pq) + (
                     ". Verified by a completed handshake with %s." % handshake["method"]
                     if handshake.get("verified") is True
                     else ". The handshake with %s failed." % handshake["method"]
                     if handshake.get("verified") is False else "")),
        _feature("ssh_mlkem", "ML-KEM hybrid (FIPS 203)", YES if mlkem else NO,
                 ", ".join(mlkem) if mlkem else ("Only the earlier NTRU Prime hybrid." if pq else "Not available.")),
        _feature("ssh_pq_hostkey", "Post-quantum host key", YES if pq_keys else NO,
                 ", ".join(pq_keys) if pq_keys else "Classical host keys only."),
        _feature("sym256", "256-bit symmetric encryption",
                 (YES if len(strong) == len(ciphers) else PARTIAL) if strong else NO,
                 "All offered ciphers use 256-bit keys." if strong and len(strong) == len(ciphers)
                 else "Available; shorter keys are offered too." if strong else "Not available."),
    ]


def ike_features(result, assessment):
    ike = result["ike"]
    negotiated = ike.get("negotiated") or {}
    mlkem = [m["name"] for m in ike.get("mlkem", []) if m["supported"]]
    bits = negotiated.get("encryption_bits")
    return [
        _feature("ike_addke", "ML-KEM additional key exchange",
                 (YES if negotiated.get("additional_key_exchange") else PARTIAL) if mlkem else NO,
                 (", ".join(mlkem) + ("." if negotiated.get("additional_key_exchange")
                                      else "; accepted, but not chosen when a classical-only option is offered."))
                 if mlkem else "Not accepted."),
        _feature("ike_intermediate", "Intermediate exchange", YES if ike.get("intermediate") else NO,
                 "Announced by the gateway." if ike.get("intermediate") else "Not announced."),
        _feature("ike_ppk", "Post-quantum preshared keys (PPK)", YES if ike.get("ppk") else NO,
                 "Supported; whether peers use one is not visible from outside." if ike.get("ppk")
                 else "Not announced."),
        _feature("sym256", "256-bit symmetric encryption",
                 UNKNOWN if not negotiated.get("encryption") else YES if bits and bits >= 256 else NO,
                 "Negotiated %s." % negotiated["encryption"] if negotiated.get("encryption") else "Nothing negotiated."),
    ]


def _link_is_pq(cert):
    """A certificate resists a quantum forger only when its own key and the signature on it both do."""
    return bool(cert.get("key_post_quantum") and cert.get("signature_post_quantum"))


def _describe_link(cert, chain):
    role = "leaf" if cert is chain[0] else "root" if cert.get("self_signed") else "intermediate"
    name = " %s" % cert["subject_cn"] if cert.get("subject_cn") else ""
    return "%s%s (%s key, signed with %s)" % (role, name, cert.get("key_type"), cert.get("signature_algorithm"))


def _chain_summary(chain):
    """Every certificate the server sent, one by one: a chain is only as quantum-safe as its weakest link."""
    return "%d of %d certificate(s) sent are post-quantum: %s." % (
        sum(1 for c in chain if _link_is_pq(c)), len(chain), "; ".join(_describe_link(c, chain) for c in chain))


CATEGORY = {512: 1, 768: 3, 1024: 5}


def _mlkem_level(name):
    """The ML-KEM parameter set inside a TLS group name, or 0 when it has none."""
    found = re.search(r"MLKEM(512|768|1024)", str(name or ""), re.I)
    return int(found.group(1)) if found else 0
