"""Certificate parsing and quantum classification."""

import hashlib
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from . import registry

# The extension that proves a certificate is in the public logs (1.3.6.1.4.1.11129.2.4.2), as it is encoded. Looked
# for directly, because the library reads all extensions or none: one it cannot parse would hide this one.
SCT_OID = bytes.fromhex("060a2b06010401d679020402")


def _name(name):
    try:
        return name.rfc4514_string()
    except Exception:  # malformed names should not kill a scan
        return "(unparseable)"


def _common_name(name):
    try:
        attrs = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return str(attrs[0].value) if attrs else None
    except Exception:
        return None


def _public_key(cert):
    """Return (label, bits, post_quantum)."""
    try:
        key = cert.public_key()
    except Exception:
        oid = getattr(cert, "public_key_algorithm_oid", None)
        dotted = oid.dotted_string if oid is not None else ""
        pq = registry.pq_oid_name(dotted)
        return (pq or "unknown (%s)" % (dotted or "unsupported key type"), None, bool(pq))
    if isinstance(key, rsa.RSAPublicKey):
        return ("RSA", key.key_size, False)
    if isinstance(key, ec.EllipticCurvePublicKey):
        return ("ECDSA %s" % key.curve.name, key.curve.key_size, False)
    if isinstance(key, ed25519.Ed25519PublicKey):
        return ("Ed25519", 256, False)
    if isinstance(key, ed448.Ed448PublicKey):
        return ("Ed448", 456, False)
    if isinstance(key, dsa.DSAPublicKey):
        return ("DSA", key.key_size, False)
    # Newer `cryptography` releases expose ML-DSA etc. as their own classes.
    label = type(key).__name__.replace("PublicKey", "").lstrip("_")
    oid = getattr(cert, "public_key_algorithm_oid", None)
    pq = registry.pq_oid_name(oid.dotted_string) if oid is not None else None
    return (pq or label, None, bool(pq) or any(t in label.upper() for t in ("MLDSA", "SLHDSA", "ML-DSA")))


def _signature(cert):
    """Return (label, dotted_oid, post_quantum)."""
    oid = cert.signature_algorithm_oid
    dotted = oid.dotted_string
    pq = registry.pq_oid_name(dotted)
    if pq:
        return (pq, dotted, True)
    label = getattr(oid, "_name", None)
    if not label or label == "Unknown OID":
        label = "unknown (%s)" % dotted
    return (label, dotted, False)


def describe(der):
    """Summarise one DER certificate as a JSON-friendly dict."""
    cert = x509.load_der_x509_certificate(der)
    key_label, key_bits, key_pq = _public_key(cert)
    sig_label, sig_oid, sig_pq = _signature(cert)
    sans = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
        sans += [str(v) for v in ext.value.get_values_for_type(x509.IPAddress)]
    except Exception:
        pass
    is_ca = False
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:
        pass
    return {
        "subject": _name(cert.subject),
        "subject_cn": _common_name(cert.subject),
        "issuer": _name(cert.issuer),
        "issuer_cn": _common_name(cert.issuer),
        "self_signed": cert.subject == cert.issuer,
        "is_ca": bool(is_ca),
        "serial": "%x" % cert.serial_number,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "key_type": key_label,
        "key_bits": key_bits,
        "key_post_quantum": key_pq,
        "signature_algorithm": sig_label,
        "signature_oid": sig_oid,
        "signature_post_quantum": sig_pq,
        "san": sans[:50],
        "san_count": len(sans),
        "sct": SCT_OID in cert.tbs_certificate_bytes,
        "sha256": hashlib.sha256(der).hexdigest(),
    }


def _name_matches(host, names):
    host = host.lower()
    for name in names:
        name = str(name).lower()
        if name == host or (name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]):
            return True
    return False


def problem(leaf, host):
    """What is wrong with a described certificate without looking at who issued it, or None."""
    now = datetime.now(timezone.utc)
    if leaf["self_signed"]:
        return "self-signed certificate"
    if datetime.fromisoformat(leaf["not_after"]) < now:
        return "certificate has expired"
    if datetime.fromisoformat(leaf["not_before"]) > now:
        return "certificate is not yet valid"
    if not _name_matches(host, leaf["san"] or ([leaf["subject_cn"]] if leaf["subject_cn"] else [])):
        return "certificate is not valid for %s" % host
    return None


# Products that open TLS connections to inspect them, by the name they put in the certificates they make up.
# The JavaScript scanner has the same list in src/x509.js.
INSPECTORS = [
    ("zscaler", "Zscaler"), ("fortinet", "Fortinet"), ("fortigate", "Fortinet"), ("palo alto", "Palo Alto Networks"),
    ("netskope", "Netskope"), ("goskope", "Netskope"), ("blue coat", "Blue Coat"), ("cisco umbrella", "Cisco Umbrella"),
    ("sophos", "Sophos"), ("check point", "Check Point"), ("watchguard", "WatchGuard"), ("sonicwall", "SonicWall"),
    ("barracuda", "Barracuda"), ("forcepoint", "Forcepoint"), ("websense", "Forcepoint"), ("iboss", "iboss"),
    ("securly", "Securly"), ("lightspeed", "Lightspeed Systems"), ("cloudflare for teams", "Cloudflare Gateway"),
    ("gateway ca - cloudflare", "Cloudflare Gateway"), ("kaspersky", "Kaspersky"), ("avast", "Avast"), ("avg web/mail", "AVG"),
    ("eset ssl", "ESET"), ("bitdefender", "Bitdefender"), ("adguard", "AdGuard"), ("mitmproxy", "mitmproxy"),
    ("fiddler", "Fiddler"), ("charles proxy", "Charles Proxy"), ("portswigger", "Burp Suite"),
]


def interception(leaf, host, logged, own_ca):
    """Did something between the scanner and the site answer in its place? Such a box makes up a
    certificate for the right name, but cannot put it in the public logs that browsers require of
    every public certificate authority. `logged`: proof of that came with the handshake. `own_ca`:
    the site is expected to use a certificate authority of its own, so only a known product counts.
    Returns {"issuer", "product"} or None."""
    if not leaf or "error" in leaf or leaf["self_signed"] or logged or leaf["sct"]:
        return None
    if not _name_matches(host, leaf["san"] or ([leaf["subject_cn"]] if leaf["subject_cn"] else [])):
        return None
    issuer = leaf["issuer"].lower()
    product = next((name for needle, name in INSPECTORS if needle in issuer), None)
    if not product and (own_ca or datetime.fromisoformat(leaf["not_after"]) < datetime.now(timezone.utc)):
        return None
    return {"issuer": leaf["issuer_cn"] or leaf["issuer"], "product": product}


def describe_chain(ders):
    out = []
    for der in ders:
        try:
            out.append(describe(der))
        except Exception as exc:
            out.append({"error": "could not parse certificate: %s" % exc})
    return out
