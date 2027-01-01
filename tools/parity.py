"""Grades random scan results with the Python package and prints them for tools/parity.mjs,
which grades the same results in JavaScript and requires identical output. One result in ten
is also written as a CycloneDX inventory by both.

    python3 tools/parity.py [count] [seed] | node tools/parity.mjs [file for some of the inventories]
"""

import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
from qguard import assess, ikeprobe, registry, sshprobe  # noqa: E402
from qguard.cbom import cbom  # noqa: E402

COUNT = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(1 << 30)
rnd = random.Random(SEED)
pick = rnd.choice


def maybe(chance):
    return rnd.random() < chance


def group(nothing=0.15):
    if maybe(nothing):
        return {"group": None, "kind": None}
    name, kind = pick([("X25519MLKEM768", "pq-hybrid"), ("x25519", "classical"),
                       pick([(n, k) for n, k, _ in registry.GROUPS.values()])])
    return {"group": name, "kind": kind}


def tls13():
    density, first, second, tried = pick([.1, .5, .9]), group(), group(), group()
    return {
        "groups": [{"id": "0x%04X" % code, "name": name, "kind": kind, "note": "", "supported": maybe(density),
                    "verified": pick([None, None, True, False])} for code, (name, kind, _) in registry.GROUPS.items()],
        "selected_pq_first": first["group"], "selected_pq_first_kind": first["kind"],
        "selected_classical_first": second["group"], "pq_enforced": maybe(.5),
        "ciphers": [registry.describe_cipher(c) for c in registry.TLS13_CIPHERS if maybe(.5)],
        "pq_handshake": pick([None, {"group": tried["group"] or "X25519MLKEM768", "verified": pick([True, False, None]),
                                     "error": pick([None, "timeout"])}]),
    }


def tls12():
    return {
        "version": pick(["TLS 1.2", "TLS 1.2", "TLS 1.0"]),
        "ciphers": [registry.describe_cipher(c) for c in rnd.sample(list(registry.LEGACY_CIPHERS), rnd.randint(0, 6))],
        "curves": pick([["x25519"], ["secp192r1", "x25519"], []]), "dh_bits": pick([None, None, 512, 1023, 1024, 2047, 2048]),
        "kex_signature": pick([None, "rsa_pss_rsae_sha256", "ecdsa_sha1"]), "downgrade_marker": pick([True, True, False, None]),
    }


def certificate(number):
    key, bits, key_pq = pick([("RSA", pick([512, 1024, 2047, 2048, 4096]), False), ("RSA", None, False),
                              ("ECDSA secp256r1", 256, False), ("ECDSA secp192r1", 192, False), ("ML-DSA-65", None, True)])
    signature = pick(["sha256WithRSAEncryption", "sha1WithRSAEncryption", "ecdsa-with-SHA1", "ML-DSA-65", "ML-DSA-65"])
    expires = datetime.now(timezone.utc) + timedelta(days=pick([-9, 5, 90]), hours=5)
    return {"subject_cn": pick([None, "x%d" % number]), "key_type": key, "key_bits": bits, "key_post_quantum": key_pq,
            "signature_algorithm": signature, "signature_post_quantum": signature == "ML-DSA-65",
            "self_signed": maybe(.3), "not_after": expires.isoformat(timespec="seconds"),
            "subject": pick(["CN=x%d" % number, ""]), "issuer": "CN=ca", "not_before": "2026-01-01T00:00:00+00:00",
            "sha256": "%064x" % rnd.getrandbits(256)}


def tls():
    return {
        "address": "192.0.2.1",
        "protocols": [{"id": name, "supported": maybe(chance)} for name, chance in
                      (("SSL 3.0", .05), ("TLS 1.0", .2), ("TLS 1.1", .2), ("TLS 1.2", .8), ("TLS 1.3", .9))],
        "tls13": pick([None, tls13(), tls13()]), "tls12": pick([None, tls12(), tls12()]),
        "modern_client": pick([None] + [dict(group(), version=pick(["TLS 1.3", "TLS 1.2", None]),
                                             large_hello=pick(["ok", "ok", "split", "size", None]),
                                             error=pick([None, None, "alert: handshake_failure"])) for _ in range(3)]),
        "truncated": maybe(.1),
        "certificate": {"trusted": pick([True, True, None, False]), "trust_error": pick([None, "bad"]),
                        "interception": pick([None] * 8 + [{"issuer": "Zscaler Root CA", "product": "Zscaler"}, {"issuer": "x", "product": None}]),
                        "chain": pick([[], [certificate(i) for i in range(rnd.randint(1, 3))], [{"error": "x"}]])},
        "http": pick([None, {"status": 200, "hsts": pick([None, "x"]), "http3": maybe(.6),
                               "stack": pick([[], [], ["nginx"], ["Apache httpd"], ["Cloudflare", "nginx"], ["Caddy", "Varnish"], ["Envoy"]])}]),
        "service": pick(["TLS", "TLS", "SMTP STARTTLS", "POP3 STLS", "LDAP StartTLS"]), "port": pick([443, 443, 465, 993, 636, 8443]),
        "http3": pick([None, dict(group(.3), port=443, error=pick([None, "no answer"]))]),
        "other_addresses": pick([None, None, [dict(group(), address="192.0.2.%d" % i, answered=maybe(.8), error=None)
                                              for i in (2, 3)]]),
        "key_reuse": pick([None, False, False, True]),
    }


def ssh():
    if maybe(.03):
        return {"ssh": {"banner": "SSH-1.5-x", "protocol_version": "1.5", "software": pick(["x", "OpenSSH_3.4"])}}
    kex = rnd.sample(sshprobe.CLIENT_KEX_ORDER + ["diffie-hellman-group1-sha1", "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g=="],
                     rnd.randint(1, 4))
    keys = rnd.sample(["ssh-ed25519", "rsa-sha2-512", "ssh-rsa", "ssh-dss", "ssh-mldsa44-ed25519"], rnd.randint(1, 3))
    ciphers = rnd.sample(["aes256-gcm@openssh.com", "aes128-ctr", "3des-cbc", "chacha20-poly1305@openssh.com", "arcfour",
                          "none"], rnd.randint(1, 3))
    host_key, bits = pick([("ssh-ed25519", 256), ("ssh-rsa", 1024), ("ssh-rsa", 3072)])
    verified = pick([True, False, None])
    return {"ssh": {
        "banner": "SSH-2.0-x", "protocol_version": pick(["2.0", "2.0", "1.99"]), "software": pick(["x", "", "OpenSSH_9.6p1 Ubuntu-3"]), "strict_kex": maybe(.5),
        "kex": [{"name": k, "kind": sshprobe.classify_kex(k), "note": "", "weak": sshprobe.kex_weak(k)} for k in kex],
        "host_keys": [{"name": k, "kind": sshprobe.classify_hostkey(k), "weak": sshprobe.hostkey_weak(k)} for k in keys],
        "ciphers": [sshprobe.cipher_info(c) for c in ciphers],
        "macs": [{"name": m, "weak": sshprobe.mac_weak(m)} for m in rnd.sample(["hmac-sha2-256", "hmac-md5", "none"], 2)],
        "compression": ["none"], "modern_client_kex": kex[0],
        "pq_handshake": pick([None, {"method": "mlkem768x25519-sha256", "verified": verified,
                                     "host_key": host_key if verified else None, "host_key_bits": bits if verified else None,
                                     "error": None if verified else "timeout"}])}}


def ike():
    negotiated = {"group": "curve25519", "additional_key_exchange": pick([None, "ml-kem-768"]),
                  "encryption": pick([None, "AES-256-GCM"]), "encryption_bits": pick([128, 256]),
                  "prf": pick([None, "HMAC-SHA2-256"]), "integrity": pick([None, "built into AEAD", "HMAC-SHA2-256-128"])}
    return {"ike": {
        "ike_version": pick(["IKEv2"] * 9 + ["IKEv1"]), "negotiated": pick([None, negotiated, negotiated]),
        "mlkem": [{"name": name, "supported": maybe(.4)} for name in ("ml-kem-512", "ml-kem-768")],
        "groups": [{"id": g, "name": "group%d" % g, "supported": maybe(.3), "weak": g in ikeprobe.WEAK_GROUPS}
                   for g in ikeprobe.CLASSICAL_GROUPS],
        "ppk": maybe(.3), "intermediate": maybe(.5), "accepts_3des": maybe(.2), "cert_auth_requested": maybe(.3),
        "rejection": pick([None, "NO_PROPOSAL_CHOSEN"])}}


print("seed %d" % SEED, file=sys.stderr)
for _ in range(COUNT):
    kind, make, grade = pick([("tls", tls, assess.assess)] * 8 + [("ssh", ssh, assess.assess_ssh), ("ike", ike, assess.assess_ike)])
    result = make()
    graded = grade(json.loads(json.dumps(result)))
    print(json.dumps([kind, result, graded]))
    if maybe(.1):
        target = {"tls": "x.example", "ssh": "ssh://x.example", "ike": "ike://x.example"}[kind]
        lost = {"target": "lost.example", "status": "error", "error": "timeout"}
        report = {"generated_at": "2026-01-01T00:00:00+00:00", "scanner_version": "0", "results": [
            lost, dict(result, target=target, status="ok", assessment=graded, scanned_at="2026-01-01T00:00:00+00:00")]}
        print(json.dumps(["cbom", report, cbom(report, "00000000-0000-4000-8000-000000000000")]))
