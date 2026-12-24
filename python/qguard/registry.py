"""Code-point registries: TLS versions, named groups, cipher suites, OIDs.

Sources: IANA "TLS Parameters" registry, RFC 8446, FIPS 203/204/205,
RFC 10024 (ML-KEM hybrids), draft-ietf-tls-mlkem, OpenSSL's tlsgroups.h and tlssigalgs.h.
"""

VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

# kind:
#   pq-hybrid  classical ECDH combined with a post-quantum KEM (safe if either holds)
#   pq         pure post-quantum KEM
#   pq-draft   pre-standard Kyber hybrids (round-3 Kyber, superseded by ML-KEM)
#   classical  elliptic-curve / finite-field Diffie-Hellman, broken by Shor's algorithm
# Tuple: (name, kind, note)
GROUPS = {
    # --- standardised ML-KEM (FIPS 203) ---
    0x11EC: ("X25519MLKEM768", "pq-hybrid", "X25519 + ML-KEM-768; the hybrid browsers ship by default"),
    0x11EB: ("SecP256r1MLKEM768", "pq-hybrid", "P-256 + ML-KEM-768; FIPS-friendly hybrid"),
    0x11ED: ("SecP384r1MLKEM1024", "pq-hybrid", "P-384 + ML-KEM-1024; CNSA 2.0 strength hybrid"),
    0x11EE: ("curveSM2MLKEM768", "pq-hybrid", "SM2 + ML-KEM-768; Chinese-standard hybrid, not offered by browsers"),
    0x0200: ("MLKEM512", "pq", "pure ML-KEM-512 (NIST level 1)"),
    0x0201: ("MLKEM768", "pq", "pure ML-KEM-768 (NIST level 3)"),
    0x0202: ("MLKEM1024", "pq", "pure ML-KEM-1024 (NIST level 5, CNSA 2.0)"),
    # --- pre-standard drafts, deprecated ---
    0x6399: ("X25519Kyber768Draft00", "pq-draft", "obsolete draft hybrid; clients removed it in 2024-25"),
    0x639A: ("SecP256r1Kyber768Draft00", "pq-draft", "obsolete draft hybrid"),
    0xFE30: ("X25519Kyber512Draft00", "pq-draft", "obsolete experimental hybrid"),
    0xFE31: ("X25519Kyber768Draft00 (old)", "pq-draft", "obsolete experimental code point"),
    # --- classical elliptic curves ---
    0x001D: ("x25519", "classical", ""),
    0x001E: ("x448", "classical", ""),
    0x0017: ("secp256r1", "classical", ""),
    0x0018: ("secp384r1", "classical", ""),
    0x0019: ("secp521r1", "classical", ""),
    0x001F: ("brainpoolP256r1tls13", "classical", ""),
    0x0020: ("brainpoolP384r1tls13", "classical", ""),
    0x0021: ("brainpoolP512r1tls13", "classical", ""),
    0x0029: ("curveSM2", "classical", ""),
    # --- classical finite-field DH ---
    0x0100: ("ffdhe2048", "classical", ""),
    0x0101: ("ffdhe3072", "classical", ""),
    0x0102: ("ffdhe4096", "classical", ""),
    0x0103: ("ffdhe6144", "classical", ""),
    0x0104: ("ffdhe8192", "classical", ""),
}

# Curves that can appear in a TLS 1.2 ServerKeyExchange, common ones first.
TLS12_CURVES = [0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x001A, 0x001B, 0x001C, 0x0016, 0x0015, 0x0013]
LEGACY_CURVES = {0x001A: "brainpoolP256r1", 0x001B: "brainpoolP384r1", 0x001C: "brainpoolP512r1",
                 0x0015: "secp224r1", 0x0013: "secp192r1", 0x0016: "secp256k1"}

PQ_KINDS = ("pq-hybrid", "pq")


def group_name(code):
    if code in GROUPS:
        return GROUPS[code][0]
    return LEGACY_CURVES.get(code, "unknown(0x%04X)" % code)


def group_kind(code):
    return GROUPS[code][1] if code in GROUPS else "classical"


TLS13_CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
}

# TLS <= 1.2 suites worth probing for. Covers everything mainstream stacks ship.
LEGACY_CIPHERS = {
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
    0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    0xC0AE: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
    0xC0AF: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC072: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
    0xC073: "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
    0xC076: "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
    0xC077: "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
    0xC05C: "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
    0xC05D: "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
    0xC060: "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
    0xC061: "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC09E: "TLS_DHE_RSA_WITH_AES_128_CCM",
    0xC09F: "TLS_DHE_RSA_WITH_AES_256_CCM",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x0045: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
    0x0088: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0032: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
    0x0038: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC09C: "TLS_RSA_WITH_AES_128_CCM",
    0xC09D: "TLS_RSA_WITH_AES_256_CCM",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x0041: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
    0x0084: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
    0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
    0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
    0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
    0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
    0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
    0xC015: "TLS_ECDH_anon_WITH_NULL_SHA",
    0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
    0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
    0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
    0x00A6: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
    0x00A7: "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
    0x006C: "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
    0x006D: "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
    0x0046: "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
    0x0089: "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
    0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
    0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",
    0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
    0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
    0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0xC02D: "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02E: "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC031: "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
    0xC032: "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
    0xC025: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC026: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC029: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
    0xC02A: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
    0xC004: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
    0xC005: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
    0xC00E: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
    0xC00F: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
    0xC003: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC00D: "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
}


def cipher_name(code):
    return TLS13_CIPHERS.get(code) or LEGACY_CIPHERS.get(code) or "unknown(0x%04X)" % code


def describe_cipher(code):
    """Break a suite into the parts that matter for a quantum assessment."""
    name = cipher_name(code)
    tls13 = code in TLS13_CIPHERS
    if tls13:
        kex = "any (negotiated separately)"
        fs = True
    elif "_ECDHE_" in name:
        kex, fs = "ECDHE", True
    elif "_DHE_" in name:
        kex, fs = "DHE", True
    elif "_anon_" in name:
        kex, fs = "anonymous DH", False
    elif "_ECDH_" in name:
        kex, fs = "static ECDH", False
    else:
        kex, fs = "RSA key transport", False

    if "CHACHA20" in name:
        enc, bits = "ChaCha20-Poly1305", 256
    elif "_256_" in name:
        enc, bits = name.split("WITH_")[-1].rsplit("_", 1)[0] if not tls13 else "AES-256-GCM", 256
    elif "_128_" in name:
        enc, bits = name.split("WITH_")[-1].rsplit("_", 1)[0] if not tls13 else name[4:].rsplit("_", 1)[0], 128
    elif "3DES" in name:
        enc, bits = "3DES-CBC", 112
    elif "NULL" in name:
        enc, bits = "NULL", 0
    elif "DES40" in name or "_40_" in name:
        enc, bits = "export-grade", 40
    elif "DES" in name:
        enc, bits = "DES-CBC", 56
    else:
        enc, bits = "unknown", 0

    weak = []
    if "RC4" in name:
        weak.append("RC4")
    if "3DES" in name or "_DES" in name:
        weak.append("DES/3DES")
    if "NULL" in name:
        weak.append("no encryption")
    if "EXPORT" in name:
        weak.append("export-grade")
    if "_anon_" in name:
        weak.append("unauthenticated")
    if name.endswith("_MD5"):
        weak.append("MD5")
    aead = any(t in name for t in ("GCM", "CCM", "CHACHA20"))
    if not aead and not weak and not tls13:
        weak.append("CBC mode")

    # Grover's algorithm at most halves the effective key length.
    return {
        "id": "0x%04X" % code,
        "name": name,
        "kex": kex,
        "forward_secrecy": fs,
        "encryption": enc,
        "key_bits": bits,
        "quantum_bits": bits // 2,
        "aead": aead,
        "weak": weak,
    }


# Signature schemes offered in our ClientHello (TLS SignatureScheme registry).
SIG_SCHEMES = {
    0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
    0x0807: "ed25519", 0x0808: "ed448",
    0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
    0x0809: "rsa_pss_pss_sha256", 0x080A: "rsa_pss_pss_sha384", 0x080B: "rsa_pss_pss_sha512",
    0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
    0x0303: "ecdsa_sha224", 0x0301: "rsa_pkcs1_sha224",
    0x0203: "ecdsa_sha1", 0x0201: "rsa_pkcs1_sha1", 0x0202: "dsa_sha1",
    # Last because browsers do not offer SLH-DSA: a server with a second certificate should show us that one.
    0x0911: "slhdsa_sha2_128s", 0x0912: "slhdsa_sha2_128f",
    0x0913: "slhdsa_sha2_192s", 0x0914: "slhdsa_sha2_192f",
    0x0915: "slhdsa_sha2_256s", 0x0916: "slhdsa_sha2_256f",
    0x0917: "slhdsa_shake_128s", 0x0918: "slhdsa_shake_128f",
    0x0919: "slhdsa_shake_192s", 0x091A: "slhdsa_shake_192f",
    0x091B: "slhdsa_shake_256s", 0x091C: "slhdsa_shake_256f",
}

# Post-quantum signature / key OIDs that may show up in certificates.
_NIST_SIG = "2.16.840.1.101.3.4.3."
PQ_OIDS = {
    _NIST_SIG + "17": "ML-DSA-44",
    _NIST_SIG + "18": "ML-DSA-65",
    _NIST_SIG + "19": "ML-DSA-87",
    _NIST_SIG + "20": "SLH-DSA-SHA2-128s", _NIST_SIG + "21": "SLH-DSA-SHA2-128f",
    _NIST_SIG + "22": "SLH-DSA-SHA2-192s", _NIST_SIG + "23": "SLH-DSA-SHA2-192f",
    _NIST_SIG + "24": "SLH-DSA-SHA2-256s", _NIST_SIG + "25": "SLH-DSA-SHA2-256f",
    _NIST_SIG + "26": "SLH-DSA-SHAKE-128s", _NIST_SIG + "27": "SLH-DSA-SHAKE-128f",
    _NIST_SIG + "28": "SLH-DSA-SHAKE-192s", _NIST_SIG + "29": "SLH-DSA-SHAKE-192f",
    _NIST_SIG + "30": "SLH-DSA-SHAKE-256s", _NIST_SIG + "31": "SLH-DSA-SHAKE-256f",
    # Pre-hashed variants
    _NIST_SIG + "32": "HashML-DSA-44",
    _NIST_SIG + "33": "HashML-DSA-65",
    _NIST_SIG + "34": "HashML-DSA-87",
    _NIST_SIG + "35": "HashSLH-DSA-SHA2-128s",
    _NIST_SIG + "36": "HashSLH-DSA-SHA2-128f",
    _NIST_SIG + "37": "HashSLH-DSA-SHA2-192s",
    _NIST_SIG + "38": "HashSLH-DSA-SHA2-192f",
    _NIST_SIG + "39": "HashSLH-DSA-SHA2-256s",
    _NIST_SIG + "40": "HashSLH-DSA-SHA2-256f",
    _NIST_SIG + "41": "HashSLH-DSA-SHAKE-128s",
    _NIST_SIG + "42": "HashSLH-DSA-SHAKE-128f",
    _NIST_SIG + "43": "HashSLH-DSA-SHAKE-192s",
    _NIST_SIG + "44": "HashSLH-DSA-SHAKE-192f",
    _NIST_SIG + "45": "HashSLH-DSA-SHAKE-256s",
    _NIST_SIG + "46": "HashSLH-DSA-SHAKE-256f",
    # Stateful hash-based signatures (RFC 8708 / RFC 9802)
    "1.2.840.113549.1.9.16.3.17": "HSS/LMS",
    "1.3.6.1.5.5.7.6.34": "XMSS",
    "1.3.6.1.5.5.7.6.35": "XMSS^MT",
    # Pre-standard code points still seen on test servers
    "1.3.6.1.4.1.2.267.12.4.4": "Dilithium2 (draft)",
    "1.3.6.1.4.1.2.267.12.6.5": "Dilithium3 (draft)",
    "1.3.6.1.4.1.2.267.12.8.7": "Dilithium5 (draft)",
    "1.3.9999.3.11": "Falcon-512 (draft)",
    "1.3.9999.3.14": "Falcon-1024 (draft)",
}
# Composite ML-DSA (draft-ietf-lamps-pq-composite-sigs) lives under id-alg.
COMPOSITE_PREFIX = "1.3.6.1.5.5.7.6."
COMPOSITE_RANGE = range(37, 55)


def pq_oid_name(dotted):
    if dotted in PQ_OIDS:
        return PQ_OIDS[dotted]
    if dotted.startswith(COMPOSITE_PREFIX):
        tail = dotted[len(COMPOSITE_PREFIX):]
        if tail.isdigit() and int(tail) in COMPOSITE_RANGE:
            return "Composite ML-DSA (%s)" % dotted
    return None


ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
    42: "bad_certificate", 43: "unsupported_certificate", 45: "certificate_expired",
    46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied",
    50: "decode_error", 51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security",
    80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
    109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
    116: "certificate_required", 120: "no_application_protocol",
}
