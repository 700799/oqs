"""Unit and loopback integration tests. Run: python -m unittest -v"""

import datetime
import json
import os
import socket
import ssl
import struct
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from scanner import assess, registry, tlsprobe
from scanner.__main__ import main
from scanner.scan import Scanner, denied, fingerprint_stack, is_public_address, parse_target

HAVE_MLKEM = ssl.OPENSSL_VERSION_INFO >= (3, 5)


def make_cert(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .sign(key, hashes.SHA256()))
    path = os.path.join(directory, "server.pem")
    with open(path, "wb") as handle:
        handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    return path


class LoopbackServer:
    """Minimal threaded TLS server answering every request with a canned HTTP reply."""

    def __init__(self, pem, configure=None):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(pem)
        if configure:
            configure(self.ctx)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.alive = True
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while self.alive:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(5)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                if tls.recv(4096):
                    tls.sendall(b"HTTP/1.1 200 OK\r\nServer: nginx/1.27\r\n"
                                b"Strict-Transport-Security: max-age=600\r\nAlt-Svc: h3=\":443\"\r\n"
                                b"Content-Length: 0\r\n\r\n")
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def close(self):
        self.alive = False
        self.sock.close()


class ParsingTests(unittest.TestCase):
    def test_parse_target(self):
        self.assertEqual(parse_target("https://Example.COM/path?q=1"), ("example.com", 443))
        self.assertEqual(parse_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(parse_target("  sub.example.org.  "), ("sub.example.org", 443))
        self.assertEqual(parse_target("[::1]:444"), ("::1", 444))
        for bad in ("", "exa mple.com", "host:99999", "-bad-.com", "a;rm -rf /", "$(id).com"):
            with self.assertRaises(ValueError, msg=bad):
                parse_target(bad)

    def test_client_hello_shape(self):
        hello = tlsprobe.build_client_hello("example.com", 0x0303, [0x1301], groups=[0x11EC], tls13=True)
        self.assertEqual(hello[0], 0x16)
        self.assertEqual(struct.unpack("!H", hello[3:5])[0], len(hello) - 5)
        self.assertEqual(int.from_bytes(hello[6:9], "big"), len(hello) - 9)
        self.assertIn(b"example.com", hello)
        self.assertIn(bytes.fromhex("000a0004000211ec"), hello)   # supported_groups = [X25519MLKEM768]
        self.assertIn(bytes.fromhex("002b0003020304"), hello)     # supported_versions = [TLS 1.3]
        self.assertIn(bytes.fromhex("003300020000"), hello)       # empty key_share
        bare = tlsprobe.build_client_hello("example.com", 0x0300, [0x000A], extensions=False)
        self.assertNotIn(b"example.com", bare)
        self.assertEqual(bare[1:3], b"\x03\x00")

    def _reply(self, payload):
        a, b = socket.socketpair()
        try:
            a.sendall(payload)
            a.close()
            b.settimeout(2)
            return tlsprobe.read_server_flight(b)
        finally:
            b.close()

    def test_parse_hello_retry_request(self):
        exts = bytes.fromhex("002b00020304") + bytes.fromhex("0033000211ec")
        body = (b"\x03\x03" + tlsprobe.HRR_RANDOM + b"\x00" + b"\x13\x02" + b"\x00"
                + struct.pack("!H", len(exts)) + exts)
        msg = b"\x02" + len(body).to_bytes(3, "big") + body
        # Split across two records to exercise reassembly.
        rec = lambda chunk: b"\x16\x03\x03" + struct.pack("!H", len(chunk)) + chunk
        res = self._reply(rec(msg[:10]) + rec(msg[10:]))
        self.assertTrue(res.ok and res.hrr)
        self.assertEqual((res.version, res.cipher, res.group), (0x0304, 0x1302, 0x11EC))

    def test_parse_alert_and_garbage(self):
        res = self._reply(bytes.fromhex("15030300020228"))
        self.assertEqual((res.status, res.alert), ("alert", "handshake_failure"))
        self.assertEqual(self._reply(b"HTTP/1.1 400 Bad Request\r\n\r\n").status, "error")
        self.assertEqual(self._reply(b"").status, "error")

    def test_registry(self):
        c = registry.describe_cipher(0xC030)
        self.assertEqual((c["kex"], c["forward_secrecy"], c["key_bits"], c["quantum_bits"]), ("ECDHE", True, 256, 128))
        c = registry.describe_cipher(0x000A)
        self.assertFalse(c["forward_secrecy"])
        self.assertIn("DES/3DES", c["weak"])
        self.assertEqual(registry.describe_cipher(0x1301)["key_bits"], 128)
        self.assertEqual(registry.group_kind(0x11EC), "pq-hybrid")
        self.assertEqual(registry.pq_oid_name("2.16.840.1.101.3.4.3.18"), "ML-DSA-65")
        self.assertIsNone(registry.pq_oid_name("1.2.840.113549.1.1.11"))

    def test_fingerprint(self):
        self.assertEqual(fingerprint_stack({"server": "cloudflare", "cf-ray": "x"}), ["Cloudflare"])
        self.assertEqual(fingerprint_stack({"server": "nginx/1.27"}), ["nginx"])


class AbuseGuardTests(unittest.TestCase):
    def test_public_address(self):
        for addr in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.9", "169.254.169.254", "100.64.0.1",
                     "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "0.0.0.0", "224.0.0.1", "nonsense"):
            self.assertFalse(is_public_address(addr), addr)
        for addr in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"):
            self.assertTrue(is_public_address(addr), addr)

    def test_private_targets_refused(self):
        for host in ("localhost", "127.0.0.1", "169.254.169.254"):
            r = Scanner(host, 443, timeout=1).run()
            self.assertTrue(r.get("refused"), host)
            self.assertNotIn("protocols", r)

    def test_denylist(self):
        self.assertTrue(denied("a.example.com", ["example.com"]))
        self.assertTrue(denied("example.com", ["example.com"]))
        self.assertFalse(denied("notexample.com", ["example.com"]))

    def test_cli_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "r.json")
            deny = os.path.join(tmp, "deny.txt")
            with open(deny, "w") as handle:
                handle.write("blocked.example  # asked to be excluded\n")
            # too many ad hoc targets, odd port, deny-listed host, private host: nothing is written
            self.assertEqual(main(["a.example b.example c.example", "--max-adhoc", "2", "-o", out]), 2)
            self.assertEqual(main(["a.example:22", "-o", out]), 2)
            self.assertEqual(main(["www.blocked.example", "--denylist", deny, "-o", out]), 2)
            self.assertFalse(os.path.exists(out))
            self.assertEqual(main(["localhost", "-o", out]), 0)
            with open(out) as handle:
                self.assertEqual(json.load(handle)["results"], [])


def fake_result(groups=(), default=None, protocols=("TLS 1.2", "TLS 1.3"), suites12=(0xC030,), pq_cert=False,
                trusted=True):
    return {
        "protocols": [{"id": v, "supported": v in protocols}
                      for v in ("SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")],
        "tls13": {"groups": [{"name": registry.group_name(g), "kind": registry.group_kind(g), "supported": True}
                             for g in groups],
                  "selected_pq_first": registry.group_name(default) if default else None,
                  "selected_pq_first_kind": registry.group_kind(default) if default else None,
                  "selected_classical_first": "x25519", "pq_enforced": False,
                  "ciphers": [registry.describe_cipher(0x1302)]} if "TLS 1.3" in protocols else None,
        "tls12": {"ciphers": [registry.describe_cipher(c) for c in suites12], "dh_bits": None},
        "certificate": {"trusted": trusted, "trust_error": None, "chain": [{
            "self_signed": False, "key_type": "ML-DSA-65" if pq_cert else "RSA", "key_bits": None if pq_cert else 2048,
            "key_post_quantum": pq_cert, "signature_algorithm": "ML-DSA-65" if pq_cert else "sha256WithRSAEncryption",
            "signature_post_quantum": pq_cert,
            "not_after": (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=90)).isoformat()}]},
        "http": None,
    }


class GradingTests(unittest.TestCase):
    def grade(self, **kw):
        return assess.assess(fake_result(**kw))["grade"]

    def test_grades(self):
        pq = dict(groups=(0x11EC, 0x001D), default=0x11EC)
        self.assertEqual(self.grade(pq_cert=True, **pq), "A+")
        self.assertEqual(self.grade(**pq), "A")
        self.assertEqual(self.grade(groups=(0x11EC, 0x001D), default=0x001D), "B")       # PQ not preferred
        self.assertEqual(self.grade(protocols=("TLS 1.0", "TLS 1.2", "TLS 1.3"), **pq), "B")
        self.assertEqual(self.grade(trusted=False, **pq), "B")
        self.assertEqual(self.grade(suites12=(0xC030, 0x000A), **pq), "B")               # 3DES
        self.assertEqual(self.grade(groups=(0x001D,), default=0x001D), "C")
        self.assertEqual(self.grade(groups=(0x6399, 0x001D), default=0x001D), "C")       # draft Kyber only
        self.assertEqual(self.grade(protocols=("TLS 1.2",)), "D")
        self.assertEqual(self.grade(protocols=("TLS 1.1", "TLS 1.2", "TLS 1.3"), groups=(0x001D,), default=0x001D), "D")
        self.assertEqual(self.grade(protocols=("SSL 3.0", "TLS 1.2", "TLS 1.3"), **pq), "F")
        self.assertEqual(self.grade(protocols=("TLS 1.0",)), "F")
        self.assertEqual(self.grade(suites12=(0x0002,), **pq), "F")                      # NULL cipher

    def test_verdicts(self):
        a = assess.assess(fake_result(groups=(0x11EC, 0x001D), default=0x11EC))
        self.assertEqual((a["verdict"], a["key_exchange"], a["authentication"]),
                         ("Quantum-safe key exchange", "pq", "classical"))
        c = assess.assess(fake_result(groups=(0x001D,), default=0x001D))
        self.assertEqual(c["verdict"], "Not quantum-safe")
        self.assertEqual(c["findings"][0]["severity"], "bad")


class LoopbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pem = make_cert(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def scan(self, configure=None):
        server = LoopbackServer(self.pem, configure)
        try:
            return Scanner("localhost", server.port, timeout=5, allow_private=True).run()
        finally:
            server.close()

    @staticmethod
    def supported(result):
        return [p["id"] for p in result["protocols"] if p["supported"]]

    def test_default_server(self):
        r = self.scan()
        self.assertEqual(r["status"], "ok", r.get("error"))
        self.assertEqual(self.supported(r), ["TLS 1.2", "TLS 1.3"])
        groups = {g["name"] for g in r["tls13"]["groups"] if g["supported"]}
        self.assertIn("x25519", groups)
        self.assertEqual({c["name"] for c in r["tls13"]["ciphers"]},
                         {"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"})
        self.assertTrue(r["tls12"]["ciphers"])
        self.assertTrue(all(c["kex"] == "ECDHE" for c in r["tls12"]["ciphers"]))
        self.assertIn("secp256r1", r["tls12"]["curves"])
        leaf = r["certificate"]["chain"][0]
        self.assertEqual((leaf["subject_cn"], leaf["key_type"], leaf["key_post_quantum"]),
                         ("localhost", "ECDSA secp256r1", False))
        self.assertIs(r["certificate"]["trusted"], False)       # self-signed
        self.assertEqual(r["http"]["stack"], ["nginx"])
        self.assertTrue(r["http"]["http3"])
        if HAVE_MLKEM:
            self.assertIn("X25519MLKEM768", groups)
            self.assertEqual(r["tls13"]["selected_pq_first"], "X25519MLKEM768")
            self.assertEqual(r["assessment"]["key_exchange"], "pq")
            self.assertEqual(r["assessment"]["grade"], "B")     # untrusted cert caps it
        else:
            self.assertEqual(r["assessment"]["key_exchange"], "classical")

    def test_classical_only_server(self):
        r = self.scan(lambda ctx: ctx.set_ecdh_curve("prime256v1"))
        groups = [g["name"] for g in r["tls13"]["groups"] if g["supported"]]
        self.assertEqual(groups, ["secp256r1"])
        self.assertEqual(r["tls12"]["curves"], ["secp256r1"])
        self.assertEqual(r["assessment"]["key_exchange"], "classical")
        self.assertEqual(r["assessment"]["verdict"], "Not quantum-safe")

    def test_tls12_only_server(self):
        def configure(ctx):
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        r = self.scan(configure)
        self.assertEqual(self.supported(r), ["TLS 1.2"])
        self.assertIsNone(r["tls13"])
        self.assertEqual(r["assessment"]["grade"], "D")
        self.assertEqual(r["certificate"]["chain"][0]["subject_cn"], "localhost")

    def test_tls13_only_server(self):
        def configure(ctx):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        r = self.scan(configure)
        self.assertEqual(self.supported(r), ["TLS 1.3"])
        self.assertIsNone(r["tls12"])
        self.assertEqual(r["certificate"]["chain"][0]["subject_cn"], "localhost")

    def test_legacy_server(self):
        def configure(ctx):
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        r = self.scan(configure)
        self.assertEqual(self.supported(r), ["TLS 1.0", "TLS 1.1", "TLS 1.2"])
        self.assertTrue(any("Deprecated protocols" in f["title"] for f in r["assessment"]["findings"]))

    def test_not_tls(self):
        plain = socket.create_server(("127.0.0.1", 0))
        try:
            r = Scanner("127.0.0.1", plain.getsockname()[1], timeout=1, allow_private=True).run()
        finally:
            plain.close()
        self.assertEqual(r["status"], "error")

    def test_closed_port(self):
        s = socket.create_server(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = Scanner("127.0.0.1", port, timeout=1, allow_private=True).run()
        self.assertEqual(r["status"], "error")
        self.assertIn("TCP connection", r["error"])


if __name__ == "__main__":
    unittest.main()
