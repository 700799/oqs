// Code-point registries. Sources: IANA TLS Parameters, RFC 8446, FIPS 203/204/205,
// RFC 10024 (ML-KEM hybrids), draft-ietf-tls-mlkem, OpenSSL's tlsgroups.h and tlssigalgs.h.

// kind: pq-hybrid | pq | pq-draft (pre-standard Kyber) | classical. Value: [name, kind, note]
export const GROUPS = new Map(Object.entries({
 "0x11EC": [
  "X25519MLKEM768",
  "pq-hybrid",
  "X25519 + ML-KEM-768; the hybrid browsers ship by default"
 ],
 "0x11EB": [
  "SecP256r1MLKEM768",
  "pq-hybrid",
  "P-256 + ML-KEM-768; FIPS-friendly hybrid"
 ],
 "0x11ED": [
  "SecP384r1MLKEM1024",
  "pq-hybrid",
  "P-384 + ML-KEM-1024; CNSA 2.0 strength hybrid"
 ],
 "0x11EE": [
  "curveSM2MLKEM768",
  "pq-hybrid",
  "SM2 + ML-KEM-768; Chinese-standard hybrid, not offered by browsers"
 ],
 "0x0200": [
  "MLKEM512",
  "pq",
  "pure ML-KEM-512 (NIST level 1)"
 ],
 "0x0201": [
  "MLKEM768",
  "pq",
  "pure ML-KEM-768 (NIST level 3)"
 ],
 "0x0202": [
  "MLKEM1024",
  "pq",
  "pure ML-KEM-1024 (NIST level 5, CNSA 2.0)"
 ],
 "0x6399": [
  "X25519Kyber768Draft00",
  "pq-draft",
  "obsolete draft hybrid; clients removed it in 2024-25"
 ],
 "0x639A": [
  "SecP256r1Kyber768Draft00",
  "pq-draft",
  "obsolete draft hybrid"
 ],
 "0xFE30": [
  "X25519Kyber512Draft00",
  "pq-draft",
  "obsolete experimental hybrid"
 ],
 "0xFE31": [
  "X25519Kyber768Draft00 (old)",
  "pq-draft",
  "obsolete experimental code point"
 ],
 "0x001D": [
  "x25519",
  "classical",
  ""
 ],
 "0x001E": [
  "x448",
  "classical",
  ""
 ],
 "0x0017": [
  "secp256r1",
  "classical",
  ""
 ],
 "0x0018": [
  "secp384r1",
  "classical",
  ""
 ],
 "0x0019": [
  "secp521r1",
  "classical",
  ""
 ],
 "0x001F": [
  "brainpoolP256r1tls13",
  "classical",
  ""
 ],
 "0x0020": [
  "brainpoolP384r1tls13",
  "classical",
  ""
 ],
 "0x0021": [
  "brainpoolP512r1tls13",
  "classical",
  ""
 ],
 "0x0029": [
  "curveSM2",
  "classical",
  ""
 ],
 "0x0100": [
  "ffdhe2048",
  "classical",
  ""
 ],
 "0x0101": [
  "ffdhe3072",
  "classical",
  ""
 ],
 "0x0102": [
  "ffdhe4096",
  "classical",
  ""
 ],
 "0x0103": [
  "ffdhe6144",
  "classical",
  ""
 ],
 "0x0104": [
  "ffdhe8192",
  "classical",
  ""
 ]
}).map(([k, v]) => [Number(k), v]));

export const LEGACY_CURVES = new Map(Object.entries({
 "0x001A": "brainpoolP256r1",
 "0x001B": "brainpoolP384r1",
 "0x001C": "brainpoolP512r1",
 "0x0015": "secp224r1",
 "0x0013": "secp192r1",
 "0x0016": "secp256k1"
}).map(([k, v]) => [Number(k), v]));
// Curves that can appear in a TLS 1.2 ServerKeyExchange, common ones first.
export const TLS12_CURVES = [29, 23, 24, 25, 30, 26, 27, 28, 22, 21, 19];

export const TLS13_CIPHERS = new Map(Object.entries({
 "0x1301": "TLS_AES_128_GCM_SHA256",
 "0x1302": "TLS_AES_256_GCM_SHA384",
 "0x1303": "TLS_CHACHA20_POLY1305_SHA256",
 "0x1304": "TLS_AES_128_CCM_SHA256",
 "0x1305": "TLS_AES_128_CCM_8_SHA256"
}).map(([k, v]) => [Number(k), v]));

export const LEGACY_CIPHERS = new Map(Object.entries({
 "0xC02B": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
 "0xC02C": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
 "0xC02F": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
 "0xC030": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
 "0xCCA9": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
 "0xCCA8": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
 "0xCCAA": "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
 "0xC0AC": "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
 "0xC0AD": "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
 "0xC0AE": "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
 "0xC0AF": "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
 "0xC023": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
 "0xC024": "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
 "0xC027": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
 "0xC028": "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
 "0xC009": "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
 "0xC00A": "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
 "0xC013": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
 "0xC014": "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
 "0xC072": "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
 "0xC073": "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
 "0xC076": "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
 "0xC077": "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
 "0xC05C": "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
 "0xC05D": "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
 "0xC060": "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
 "0xC061": "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
 "0xC008": "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
 "0xC012": "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
 "0xC007": "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
 "0xC011": "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
 "0x009E": "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
 "0x009F": "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
 "0xC09E": "TLS_DHE_RSA_WITH_AES_128_CCM",
 "0xC09F": "TLS_DHE_RSA_WITH_AES_256_CCM",
 "0x0067": "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
 "0x006B": "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
 "0x0033": "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
 "0x0039": "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
 "0x0045": "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
 "0x0088": "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
 "0x0016": "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
 "0x0032": "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
 "0x0038": "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
 "0x009C": "TLS_RSA_WITH_AES_128_GCM_SHA256",
 "0x009D": "TLS_RSA_WITH_AES_256_GCM_SHA384",
 "0xC09C": "TLS_RSA_WITH_AES_128_CCM",
 "0xC09D": "TLS_RSA_WITH_AES_256_CCM",
 "0x003C": "TLS_RSA_WITH_AES_128_CBC_SHA256",
 "0x003D": "TLS_RSA_WITH_AES_256_CBC_SHA256",
 "0x002F": "TLS_RSA_WITH_AES_128_CBC_SHA",
 "0x0035": "TLS_RSA_WITH_AES_256_CBC_SHA",
 "0x0041": "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
 "0x0084": "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
 "0x000A": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
 "0x0005": "TLS_RSA_WITH_RC4_128_SHA",
 "0x0004": "TLS_RSA_WITH_RC4_128_MD5",
 "0x0009": "TLS_RSA_WITH_DES_CBC_SHA",
 "0x003B": "TLS_RSA_WITH_NULL_SHA256",
 "0x0002": "TLS_RSA_WITH_NULL_SHA",
 "0x0001": "TLS_RSA_WITH_NULL_MD5",
 "0x0003": "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
 "0x0008": "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
 "0x0014": "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
 "0x0018": "TLS_DH_anon_WITH_RC4_128_MD5",
 "0x0034": "TLS_DH_anon_WITH_AES_128_CBC_SHA",
 "0x003A": "TLS_DH_anon_WITH_AES_256_CBC_SHA",
 "0xC018": "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
 "0xC006": "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
 "0xC010": "TLS_ECDHE_RSA_WITH_NULL_SHA",
 "0xC015": "TLS_ECDH_anon_WITH_NULL_SHA",
 "0xC016": "TLS_ECDH_anon_WITH_RC4_128_SHA",
 "0xC017": "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
 "0xC019": "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
 "0x00A6": "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
 "0x00A7": "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
 "0x006C": "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
 "0x006D": "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
 "0x0046": "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
 "0x0089": "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
 "0x001B": "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
 "0x001A": "TLS_DH_anon_WITH_DES_CBC_SHA",
 "0x0019": "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
 "0x0017": "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
 "0x0015": "TLS_DHE_RSA_WITH_DES_CBC_SHA",
 "0x0006": "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
 "0xC02D": "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
 "0xC02E": "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
 "0xC031": "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
 "0xC032": "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
 "0xC025": "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
 "0xC026": "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
 "0xC029": "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
 "0xC02A": "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
 "0xC004": "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
 "0xC005": "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
 "0xC00E": "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
 "0xC00F": "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
 "0xC003": "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
 "0xC00D": "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA"
}).map(([k, v]) => [Number(k), v]));

// insertion order matters: it is the order offered in ClientHello. SLH-DSA comes last because
// browsers do not offer it: a server with a second certificate should show us that one.
export const SIG_SCHEMES = new Map([[2308, "mldsa44"], [2309, "mldsa65"], [2310, "mldsa87"], [1027, "ecdsa_secp256r1_sha256"], [1283, "ecdsa_secp384r1_sha384"], [1539, "ecdsa_secp521r1_sha512"], [2055, "ed25519"], [2056, "ed448"], [2052, "rsa_pss_rsae_sha256"], [2053, "rsa_pss_rsae_sha384"], [2054, "rsa_pss_rsae_sha512"], [2057, "rsa_pss_pss_sha256"], [2058, "rsa_pss_pss_sha384"], [2059, "rsa_pss_pss_sha512"], [1025, "rsa_pkcs1_sha256"], [1281, "rsa_pkcs1_sha384"], [1537, "rsa_pkcs1_sha512"], [771, "ecdsa_sha224"], [769, "rsa_pkcs1_sha224"], [515, "ecdsa_sha1"], [513, "rsa_pkcs1_sha1"], [514, "dsa_sha1"], [2321, "slhdsa_sha2_128s"], [2322, "slhdsa_sha2_128f"], [2323, "slhdsa_sha2_192s"], [2324, "slhdsa_sha2_192f"], [2325, "slhdsa_sha2_256s"], [2326, "slhdsa_sha2_256f"], [2327, "slhdsa_shake_128s"], [2328, "slhdsa_shake_128f"], [2329, "slhdsa_shake_192s"], [2330, "slhdsa_shake_192f"], [2331, "slhdsa_shake_256s"], [2332, "slhdsa_shake_256f"]]);

export const PQ_OIDS = {
 "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
 "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
 "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
 "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
 "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
 "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
 "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
 "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
 "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
 "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
 "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
 "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
 "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
 "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
 "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
 "2.16.840.1.101.3.4.3.32": "HashML-DSA-44",
 "2.16.840.1.101.3.4.3.33": "HashML-DSA-65",
 "2.16.840.1.101.3.4.3.34": "HashML-DSA-87",
 "2.16.840.1.101.3.4.3.35": "HashSLH-DSA-SHA2-128s",
 "2.16.840.1.101.3.4.3.36": "HashSLH-DSA-SHA2-128f",
 "2.16.840.1.101.3.4.3.37": "HashSLH-DSA-SHA2-192s",
 "2.16.840.1.101.3.4.3.38": "HashSLH-DSA-SHA2-192f",
 "2.16.840.1.101.3.4.3.39": "HashSLH-DSA-SHA2-256s",
 "2.16.840.1.101.3.4.3.40": "HashSLH-DSA-SHA2-256f",
 "2.16.840.1.101.3.4.3.41": "HashSLH-DSA-SHAKE-128s",
 "2.16.840.1.101.3.4.3.42": "HashSLH-DSA-SHAKE-128f",
 "2.16.840.1.101.3.4.3.43": "HashSLH-DSA-SHAKE-192s",
 "2.16.840.1.101.3.4.3.44": "HashSLH-DSA-SHAKE-192f",
 "2.16.840.1.101.3.4.3.45": "HashSLH-DSA-SHAKE-256s",
 "2.16.840.1.101.3.4.3.46": "HashSLH-DSA-SHAKE-256f",
 "1.2.840.113549.1.9.16.3.17": "HSS/LMS",
 "1.3.6.1.5.5.7.6.34": "XMSS",
 "1.3.6.1.5.5.7.6.35": "XMSS^MT",
 "1.3.6.1.4.1.2.267.12.4.4": "Dilithium2 (draft)",
 "1.3.6.1.4.1.2.267.12.6.5": "Dilithium3 (draft)",
 "1.3.6.1.4.1.2.267.12.8.7": "Dilithium5 (draft)",
 "1.3.9999.3.11": "Falcon-512 (draft)",
 "1.3.9999.3.14": "Falcon-1024 (draft)"
};

export const ALERTS = {
 "0": "close_notify",
 "10": "unexpected_message",
 "20": "bad_record_mac",
 "40": "handshake_failure",
 "42": "bad_certificate",
 "43": "unsupported_certificate",
 "45": "certificate_expired",
 "46": "certificate_unknown",
 "47": "illegal_parameter",
 "48": "unknown_ca",
 "49": "access_denied",
 "50": "decode_error",
 "51": "decrypt_error",
 "70": "protocol_version",
 "71": "insufficient_security",
 "80": "internal_error",
 "86": "inappropriate_fallback",
 "90": "user_canceled",
 "109": "missing_extension",
 "110": "unsupported_extension",
 "112": "unrecognized_name",
 "116": "certificate_required",
 "120": "no_application_protocol"
};

export const VERSIONS = new Map([[0x0300, 'SSL 3.0'], [0x0301, 'TLS 1.0'], [0x0302, 'TLS 1.1'], [0x0303, 'TLS 1.2'], [0x0304, 'TLS 1.3']]);
