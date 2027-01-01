"""Unit and loopback integration tests. Run from python/: python -m unittest -v"""

import base64
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from qguard import __version__, advice, assess, certinfo, quicprobe, registry, tls13, tlsprobe
from qguard import scan as scan_module
from qguard.__main__ import main
from qguard.cbom import cbom
from qguard.scan import Scanner, denied, fingerprint_stack, is_public_address, parse_target, target_key

HAVE_MLKEM = ssl.OPENSSL_VERSION_INFO >= (3, 5)
needs_mlkem = unittest.skipUnless(HAVE_MLKEM and tls13.SUPPORTED, "needs ML-KEM in OpenSSL and in cryptography")


def make_cert(directory, host="localhost", issuer=None, sct=False, days=30):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host)])
    by = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, issuer or host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(by).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=40)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False))
    if sct:
        cert = cert.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2"), b"\x04\x05proof"), False)
    cert = cert.sign(key, hashes.SHA256())
    path = os.path.join(directory, "server.pem")
    with open(path, "wb") as handle:
        handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    return path


class LoopbackServer:
    """Minimal threaded TLS server answering every request with a canned HTTP reply."""

    def __init__(self, pem, configure=None, smtp=False, alt_svc='h3=":443"'):
        self.smtp, self.alt_svc = smtp, alt_svc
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
            if self.smtp:
                conn.sendall(b"220 mx.test ESMTP Postfix\r\n")
                if not conn.recv(1024).upper().startswith(b"EHLO"):
                    return
                conn.sendall(b"250-mx.test\r\n250-PIPELINING\r\n" + (b"250-STARTTLS\r\n" if self.smtp != "plain" else b"")
                             + b"250 8BITMIME\r\n")
                if not conn.recv(1024).upper().startswith(b"STARTTLS"):
                    return
                conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                if tls.recv(4096):
                    tls.sendall(b"HTTP/1.1 200 OK\r\nServer: nginx/1.27\r\n"
                                b"Strict-Transport-Security: max-age=600\r\nAlt-Svc: "
                                + (self.alt_svc % self.port if "%d" in self.alt_svc else self.alt_svc).encode()
                                + b"\r\nContent-Length: 0\r\n\r\n")
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def close(self):
        self.alive = False
        self.sock.close()


class FaultyProxy:
    """A TCP proxy in front of a healthy TLS server that misbehaves in one way:

    reads-once   gives up unless the whole ClientHello is in the first read
    drops-large  hangs up on any ClientHello over 1000 bytes
    lossy        drops each small hello the first time and every other large one
    late         drops the first two hellos over 1000 bytes, then behaves
    bad-kem      damages the server's ML-KEM ciphertext
    no-marker    erases the TLS 1.3 downgrade marker
    reuse        always presents the same X25519 key in TLS 1.2
    not-http     refuses the web's ALPN names, as Dovecot does
    no-name      has no certificate: only a request for another key share still goes out, as with Go
    """

    def __init__(self, port, fault):
        self.target, self.fault, self.seen, self.large = port, fault, set(), 0
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _whole(data):
        return len(data) >= 5 and len(data) >= 5 + struct.unpack("!H", data[3:5])[0]

    def _refuse(self, hello):
        if self.fault == "drops-large":
            return len(hello) > 1000
        if self.fault == "late":
            self.large += len(hello) > 1000
            return len(hello) > 1000 and self.large <= 2
        if self.fault != "lossy":
            return False
        if len(hello) > 1000:
            self.large += 1
            return self.large % 2 == 1
        known = hello in self.seen
        self.seen.add(hello)
        return not known

    def _damage(self, record):
        record = bytearray(record)
        if self.fault == "no-name" and record[11:15] != b"\xcf\x21\xad\x74":
            return b"\x15\x03\x03\x00\x02\x02\x50"
        if record[0] != 0x16 or record[5] != 2:
            return record
        if self.fault == "bad-kem" and struct.unpack("!H", record[3:5])[0] > 1000:
            record[500] ^= 1
        if self.fault == "no-marker" and record[35:42] == b"DOWNGRD":
            record[35:43] = b"\x07" * 8
        at = record.find(b"\x03\x00\x1d\x20") if self.fault == "reuse" else -1
        if at > 0:
            record[at + 4:at + 36] = b"\x09" * 32
        return record

    def _handle(self, client):
        def pump(source, sink):
            try:
                while data := source.recv(16384):
                    sink.sendall(data)
            except OSError:
                pass
            for end in (source, sink):
                try:
                    end.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        with client:
            try:
                hello = b""
                while not self._whole(hello):
                    chunk = client.recv(16384)
                    hello += chunk
                    if not chunk or (self.fault == "reads-once" and not self._whole(hello)):
                        return
                if self._refuse(hello):
                    return
                if self.fault == "not-http" and b"http/1.1" in hello:
                    client.sendall(b"\x15\x03\x03\x00\x02\x02\x78")
                    return
                with socket.create_connection(("127.0.0.1", self.target)) as server:
                    server.sendall(hello)
                    reply = b""
                    while not self._whole(reply):
                        chunk = server.recv(16384)
                        if not chunk:
                            return
                        reply += chunk
                    client.sendall(self._damage(reply))
                    back = threading.Thread(target=pump, args=(client, server), daemon=True)
                    back.start()
                    pump(server, client)
                    back.join(5)
            except OSError:
                pass

    def close(self):
        self.sock.close()


class FakeQUIC:
    """Answers any Initial packet with a HelloRetryRequest for `group`. mode: retry, refuse or silent."""

    def __init__(self, port, group, mode=None):
        self.group, self.mode, self.scid = group, mode, os.urandom(8)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", port))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                data, peer = self.sock.recvfrom(4096)
            except OSError:
                return
            if self.mode != "silent" and len(data) >= 1200:
                self.sock.sendto(self._answer(data), peer)

    def _answer(self, data):
        dcid = data[6:6 + data[5]]
        at = 6 + data[5]
        client, token = data[at + 1:at + 1 + data[at]], data[at + 1 + data[at]]
        ids = bytes([len(client)]) + client + bytes([len(self.scid)]) + self.scid
        if self.mode == "retry" and not token:
            return b"\xf0" + struct.pack("!I", 1) + ids + b"token" + bytes(16)
        exts = struct.pack("!HHHHHH", 43, 2, 0x0304, 51, 2, self.group)
        body = b"\x03\x03" + tlsprobe.HRR_RANDOM + b"\x00\x13\x01\x00" + struct.pack("!H", len(exts)) + exts
        crypt, ack = b"\x02" + len(body).to_bytes(3, "big") + body, b"\x02\x00\x00\x00\x00"
        frames = ack + (b"\x1c\x41\x28\x00\x00" if self.mode == "refuse" else      # out of order on purpose
                        bytes([6, 20, len(crypt) - 20]) + crypt[20:] + bytes([6, 0, 20]) + crypt[:20])
        head = b"\xc1" + struct.pack("!I", 1) + ids + b"\x00" + struct.pack("!HH", 0x4000 | (2 + len(frames) + 16), 7)
        keys = quicprobe.InitialKeys(dcid, "server")
        packet = bytearray(head + keys.aead.encrypt(keys.nonce(7), frames, head))
        mask = keys.mask(bytes(packet[len(head) + 2:len(head) + 18]))
        packet[0] ^= mask[0] & 0x0F
        packet[len(head) - 2] ^= mask[1]
        packet[len(head) - 1] ^= mask[2]
        return bytes(packet)

    def close(self):
        self.sock.close()


class QUICTests(unittest.TestCase):
    def test_rfc9001_server_packet(self):
        packet = bytes.fromhex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f"
            "5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795"
            "d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee")
        chunks, res = {}, tlsprobe.ProbeResult()
        quicprobe.read_datagram(packet, bytes.fromhex("8394c8f03e515708"), chunks)
        tlsprobe._parse_server_hello(chunks[0][4:], res)
        self.assertEqual((res.version, res.cipher, res.group), (0x0304, 0x1301, 0x001D))

    def test_group_over_quic(self):
        def ask(group, mode=None):
            server = FakeQUIC(0, group, mode)
            try:
                return quicprobe.probe("127.0.0.1", server.port, "localhost", [0x11EC, 0x1D], 0.3)
            finally:
                server.close()
        self.assertEqual(ask(0x11EC), (0x11EC, None))
        self.assertEqual(ask(0x1D, "retry"), (0x1D, None))              # address validation first
        self.assertEqual(ask(0x1D, "refuse"), (None, "alert: handshake_failure"))
        self.assertEqual(ask(0x1D, "silent"), (None, "no answer"))


class ParsingTests(unittest.TestCase):
    def test_parse_target(self):
        self.assertEqual(parse_target("https://Example.COM/path?q=1"), ("tls", "example.com", 443))
        self.assertEqual(parse_target("example.com:8443"), ("tls", "example.com", 8443))
        self.assertEqual(parse_target("  sub.example.org.  "), ("tls", "sub.example.org", 443))
        self.assertEqual(parse_target("[::1]:444"), ("tls", "::1", 444))
        self.assertEqual(parse_target("ssh://Host.example"), ("ssh", "host.example", 22))
        self.assertEqual(parse_target("ike://vpn.example"), ("ike", "vpn.example", 500))
        self.assertEqual(parse_target("smtp://mx.example:587"), ("smtp", "mx.example", 587))
        self.assertEqual(parse_target("imaps://mail.example"), ("tls", "mail.example", 993))
        for text in ("example.com", "example.com:8443", "ssh://h.example", "ssh://h.example:2222",
                     "ike://v.example", "smtp://mx.example:587", "imap://mail.example"):
            self.assertEqual(target_key(*parse_target(text)), text)
        for bad in ("", "exa mple.com", "host:99999", "-bad-.com", "a;rm -rf /", "$(id).com", "gopher://x.example"):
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

    def test_registry_additions(self):
        self.assertEqual(registry.group_kind(0x11EE), "pq-hybrid")                        # curveSM2MLKEM768
        self.assertEqual(registry.pq_oid_name("2.16.840.1.101.3.4.3.46"), "HashSLH-DSA-SHAKE-256f")
        # A server with only an SLH-DSA certificate can answer us, but one with a second certificate shows that instead.
        self.assertEqual(list(registry.SIG_SCHEMES.values())[-1], "slhdsa_shake_256f")
        ecdh = registry.describe_cipher(0xC031)
        self.assertEqual((ecdh["kex"], ecdh["forward_secrecy"]), ("static ECDH", False))
        self.assertEqual(registry.describe_cipher(0xC010)["weak"], ["no encryption"])
        self.assertEqual(registry.describe_cipher(0x00A7)["weak"], ["unauthenticated"])
        self.assertEqual(registry.describe_cipher(0x0006)["encryption"], "export-grade")

    def test_fingerprint(self):
        self.assertEqual(fingerprint_stack({"server": "cloudflare", "cf-ray": "x"}), ["Cloudflare"])
        self.assertEqual(fingerprint_stack({"server": "nginx/1.27"}), ["nginx"])


class AbuseGuardTests(unittest.TestCase):
    def test_public_address(self):
        for addr in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.9", "169.254.169.254", "100.64.0.1",
                     "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "0.0.0.0", "224.0.0.1", "nonsense",
                     "64:ff9b::a00:1", "64:ff9b:1::a00:1", "2002:0a00:0001::1", "2001:0:a00:1::1", "2001:db8::1"):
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
            self.assertEqual(main(["localhost", "-o", out]), 1)
            with open(out) as handle:
                self.assertEqual(json.load(handle)["results"], [])
            self.assertEqual(main(["localhost", "--ignore-errors"]), 0)
            self.assertEqual(main([]), 2)

    @staticmethod
    def run_cli(*args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([*args, "--any-port", "--allow-private"])
        return code, out.getvalue()

    def test_cli_explains_results(self):
        old = "ssh://127.0.0.1:%d" % FakeSSH("SSH-2.0-OpenSSH_8.9p1", kex=["curve25519-sha256"]).port
        good = "ssh://127.0.0.1:%d" % FakeSSH("SSH-2.0-OpenSSH_10.0", kex=["mlkem768x25519-sha256"]).port
        code, text = self.run_cli(old, "--protocols", "ssh")
        self.assertEqual(code, 0)                                # a bad grade is a result, not a failure
        self.assertRegex(text, r"C   No  .*\n    Why: Every session.*\n    - No post-quantum key exchange\n    Fix: .*\n"
                               r"      OpenSSH, sshd_config .*:\n        KexAlgorithms \^mlkem768x25519-sha256\n$")
        self.assertRegex(self.run_cli(old, "--protocols", "ssh", "--brief")[1], r"^ssh:[^\n]*\n$")
        if tls13.SUPPORTED:
            self.assertRegex(self.run_cli(good, "--protocols", "ssh")[1],
                             r"^ssh:\S+ +A   Yes, for current SSH clients +kex=mlkem768x25519-sha256 *\n$")
        self.assertEqual(self.run_cli(old, "not_a_host!", "--protocols", "ssh", "--brief")[0], 1)     # one was never scanned


class InterceptionTests(unittest.TestCase):
    """A box between the scanner and the site makes up certificates that no public log has seen."""

    def leaf(self, host="site.example", **options):
        with tempfile.TemporaryDirectory() as tmp, open(make_cert(tmp, host, **options), "rb") as handle:
            cert = x509.load_pem_x509_certificate(handle.read())
        return certinfo.describe(cert.public_bytes(serialization.Encoding.DER))

    def test_rule(self):
        box = self.leaf(issuer="Office Proxy CA")
        self.assertEqual(certinfo.interception(box, "site.example", False, False), {"issuer": "Office Proxy CA", "product": None})
        self.assertIsNone(certinfo.interception(box, "site.example", True, False))      # the proof came with the handshake
        self.assertIsNone(certinfo.interception(box, "site.example", False, True))      # a CA of its own is expected
        self.assertIsNone(certinfo.interception(box, "other.example", False, False))    # such boxes use the right name
        real = self.leaf(issuer="Office Proxy CA", sct=True)
        self.assertEqual((real["sct"], box["sct"], certinfo.interception(real, "site.example", False, False)), (True, False, None))
        self.assertIsNone(certinfo.interception(self.leaf(), "site.example", False, False))                 # self-signed
        self.assertIsNone(certinfo.interception(self.leaf(issuer="Old CA", days=-3), "site.example", False, False))
        for own in (False, True):
            self.assertEqual(certinfo.interception(self.leaf(issuer="Zscaler Root CA"), "site.example", False, own),
                             {"issuer": "Zscaler Root CA", "product": "Zscaler"})
        for nothing in (None, {"error": "x"}):
            self.assertIsNone(certinfo.interception(nothing, "site.example", False, False))

    @unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
    def test_proof_in_the_handshake(self):
        proof = bytes.fromhex("00001180" "0012" "0007" "0005" "0003616263")             # for TLS 1.2 and TLS 1.3 servers
        with tempfile.TemporaryDirectory() as tmp:
            pem, info = make_cert(tmp), os.path.join(tmp, "info.pem")
            with open(info, "w") as handle:
                handle.write("-----BEGIN SERVERINFOV2 FOR CT-----\n%s\n-----END SERVERINFOV2 FOR CT-----\n"
                             % base64.b64encode(proof).decode())
            # Only the step that reads the certificate: s_server answers one connection at a time.
            tls13_step, tls12_step = lambda s: s._exchange(groups=[0x001D]), lambda s: s.legacy(0x0303)
            for step, args, logged in ((tls13_step, ["-serverinfo", info], True), (tls12_step, ["-serverinfo", info], True),
                                       (tls13_step, [], False), (tls12_step, [], False)):
                with socket.create_server(("127.0.0.1", 0)) as free:
                    port = free.getsockname()[1]
                server = subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", pem, "-www"] + args,
                                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    time.sleep(0.4)
                    scanner = Scanner("localhost", port, timeout=4, allow_private=True)
                    scanner.address = "127.0.0.1"
                    self.assertTrue(step(scanner))
                    self.assertEqual(scanner.logged, logged)
                finally:
                    server.kill()
                    server.wait()

    def test_no_grade_when_something_else_answered(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = LoopbackServer(make_cert(tmp, issuer="Zscaler Intermediate Root CA"))
            try:
                target = "localhost:%d" % server.port
                a = scan_module.scan(target, allow_private=True)["assessment"]
                self.assertEqual((a["grade"], a["verdict"], a["answer"], a["advice"]),
                                 ("?", "Not measured", {"value": "unknown", "text": "Can't tell"}, None))
                self.assertEqual((a["findings"][0]["title"], a["findings"][0]["severity"]), ("The connection was intercepted", "warn"))
                self.assertTrue(a["summary"].startswith("Zscaler answered instead of the site"))
                code, text = AbuseGuardTests.run_cli(target)
                self.assertEqual(code, 1)
                self.assertRegex(text, r"\?   Can't tell .*\n    Why: Zscaler answered.*\n.*issued by "
                                       r'"Zscaler Intermediate Root CA"\n    Try: ')
                self.assertEqual(AbuseGuardTests.run_cli(target, "--ignore-errors")[0], 0)
            finally:
                server.close()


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


def name_list(names):
    data = ",".join(names).encode()
    return struct.pack("!I", len(data)) + data


def ssh_string(data):
    return struct.pack("!I", len(data)) + data


def mpint(n):
    return ssh_string(n.to_bytes(n.bit_length() // 8 + 1, "big"))


class FakeSSH:
    """Sends a banner and a KEXINIT, and completes mlkem768x25519-sha256 with a signed reply.
    fault: "secret" (computes a different shared secret) or "close" (hangs up when the exchange starts)."""

    def __init__(self, banner, kex=(), host_keys=("ssh-ed25519",), ciphers=("aes256-gcm@openssh.com",),
                 macs=("hmac-sha2-256",), client_ciphers=None, client_macs=None, rsa_bits=2048, fault=None):
        self.banner, self.fault = banner.encode(), fault
        payload = b"\x14" + bytes(16)
        for names in (kex, host_keys, client_ciphers or ciphers, ciphers, client_macs or macs, macs, ["none"], ["none"], [], []):
            payload += name_list(names)
        self.init = payload + b"\x00" + bytes(4)
        self.key = (rsa.generate_private_key(65537, rsa_bits) if host_keys[0].startswith("rsa") else
                    ec.generate_private_key(ec.SECP256R1()) if host_keys[0].startswith("ecdsa") else
                    ed25519.Ed25519PrivateKey.generate())
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    @staticmethod
    def _packet(payload):
        pad = 8 - (len(payload) + 5) % 8 + 4
        return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + bytes(pad)

    @staticmethod
    def _read(stream):
        head = stream.read(5)
        if len(head) < 5:
            raise OSError("closed")
        length, pad = struct.unpack("!IB", head)
        return stream.read(length - 1)[:length - 1 - pad]

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn, conn.makefile("rb") as stream:
                conn.settimeout(2)
                try:
                    conn.sendall(b"Welcome\r\n" + self.banner + b"\r\n" + self._packet(self.init))
                    client = stream.readline().strip()
                    client_init, first = self._read(stream), self._read(stream)
                    if self.fault != "close":
                        conn.sendall(self._packet(self._reply(client, client_init, first[5:])))
                        stream.read(1)
                except (OSError, struct.error):
                    pass

    def _sign(self, digest):
        """(host key blob, signature blob)"""
        public = self.key.public_key()
        if isinstance(self.key, rsa.RSAPrivateKey):
            n = public.public_numbers()
            return (ssh_string(b"ssh-rsa") + mpint(n.e) + mpint(n.n),
                    ssh_string(b"rsa-sha2-512") + ssh_string(self.key.sign(digest, padding.PKCS1v15(), hashes.SHA512())))
        if isinstance(self.key, ec.EllipticCurvePrivateKey):
            point = public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            r, s = decode_dss_signature(self.key.sign(digest, ec.ECDSA(hashes.SHA256())))
            name = ssh_string(b"ecdsa-sha2-nistp256")
            return name + ssh_string(b"nistp256") + ssh_string(point), name + ssh_string(mpint(r) + mpint(s))
        return (ssh_string(b"ssh-ed25519") + ssh_string(public.public_bytes_raw()),
                ssh_string(b"ssh-ed25519") + ssh_string(self.key.sign(digest)))

    def _reply(self, client, client_init, sent):
        shared, ciphertext = tls13.mlkem.MLKEM768PublicKey.from_public_bytes(sent[:1184]).encapsulate()
        mine = x25519.X25519PrivateKey.generate()
        exchanged = mine.exchange(x25519.X25519PublicKey.from_public_bytes(sent[1184:]))
        reply = ciphertext + mine.public_key().public_bytes_raw()
        secret = hashlib.sha256((os.urandom(32) if self.fault == "secret" else shared) + exchanged).digest()
        blob = self._sign(b"")[0]
        digest = hashlib.sha256(b"".join(map(ssh_string, (
            client, self.banner, client_init, self.init, blob, sent, reply, secret)))).digest()
        return b"\x1f" + ssh_string(blob) + ssh_string(reply) + ssh_string(self._sign(digest)[1])

    def scan(self):
        try:
            return Scanner("127.0.0.1", self.port, timeout=3, allow_private=True, proto="ssh").run()
        finally:
            self.sock.close()


class SSHTests(unittest.TestCase):
    def test_modern_server(self):
        r = FakeSSH("SSH-2.0-OpenSSH_10.0", kex=["mlkem768x25519-sha256", "sntrup761x25519-sha512",
                    "curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"]).scan()
        self.assertEqual(r["status"], "ok", r.get("error"))
        self.assertEqual(r["ssh"]["software"], "OpenSSH_10.0")
        self.assertEqual([k["kind"] for k in r["ssh"]["kex"]], ["pq-hybrid", "pq-hybrid", "classical"])
        self.assertTrue(r["ssh"]["strict_kex"])
        a = r["assessment"]
        self.assertEqual((a["grade"], a["key_exchange"], a["default_group"]), ("A", "pq", "mlkem768x25519-sha256"))
        self.assertEqual({f["id"]: f["status"] for f in a["features"]},
                         {"ssh_pq_kex": "yes", "ssh_mlkem": "yes", "ssh_pq_hostkey": "no", "sym256": "yes"})

    def test_classical_and_weak(self):
        r = FakeSSH("SSH-2.0-dropbear_2019", kex=["curve25519-sha256", "ecdh-sha2-nistp256"]).scan()
        self.assertEqual((r["assessment"]["grade"], r["assessment"]["verdict"]), ("C", "Not quantum-safe"))
        r = FakeSSH("SSH-2.0-old", kex=["diffie-hellman-group1-sha1"], host_keys=["ssh-rsa", "ssh-dss"],
                    ciphers=["aes128-cbc", "3des-cbc"], macs=["hmac-md5"]).scan()
        self.assertEqual(r["assessment"]["grade"], "D")
        r = FakeSSH("SSH-2.0-x", kex=["sntrup761x25519-sha512"], ciphers=["arcfour", "aes256-ctr"]).scan()
        self.assertEqual(r["assessment"]["grade"], "F")
        self.assertEqual(r["assessment"]["verdict"], "Insecure today")

    def test_weak_methods_under_other_names(self):
        mechanism = "toWM5Slw5Ew8Mqkay+al2g=="
        for name, weak in (("gss-group1-sha1-" + mechanism, "SHA-1 and 1024-bit DH"), ("gss-gex-sha1-" + mechanism, "SHA-1"),
                           ("diffie-hellman-group1-sha256", "1024-bit DH"), ("ecdh-sha2-1.2.840.10045.3.1.1", "small curve"),
                           ("ecdh-sha2-nistp192", "small curve"), ("Diffie-Hellman-Group14-SHA1", "SHA-1"),
                           ("gss-group14-sha256-" + mechanism, ""), ("gss-curve25519-sha256-" + mechanism, ""),
                           ("ecdh-sha2-nistp256", ""), ("curve25519-sha256", "")):
            r = FakeSSH("SSH-2.0-OpenSSH_8.7", kex=["curve25519-sha256", name]).scan()
            self.assertEqual((r["ssh"]["kex"][-1]["weak"], r["assessment"]["grade"]), (weak, "D" if weak else "C"), name)
        r = FakeSSH("SSH-2.0-x", kex=["curve25519-sha256"], host_keys=["ssh-ed25519", "ssh-rsa-cert-v01@openssh.com", "null"],
                    ciphers=["aes256-ctr", "idea-cbc", "des-cbc@ssh.com", "seed-cbc@ssh.com", "serpent256-ctr"],
                    macs=["hmac-sha1", "hmac-ripemd160", "md5"]).scan()
        self.assertEqual([k["weak"] for k in r["ssh"]["host_keys"]], ["", "RSA with SHA-1", ""])
        self.assertEqual([(c["weak"], c["key_bits"]) for c in r["ssh"]["ciphers"]],
                         [("", 256), ("IDEA", 128), ("DES", 56), ("CBC mode", 0), ("", 256)])
        self.assertEqual([m["weak"] for m in r["ssh"]["macs"]], ["", "", "no integrity"])     # HMAC survives collisions

    def test_extension_signals_are_not_methods(self):
        r = FakeSSH("SSH-2.0-dropbear_2025.88", kex=["curve25519-sha256", "kexguess2@matt.ucc.asn.au", "ext-info-s",
                                                     "kex-strict-s"]).scan()
        self.assertEqual(([k["name"] for k in r["ssh"]["kex"]], r["ssh"]["strict_kex"]), (["curve25519-sha256"], True))

    @unittest.skipUnless(tls13.SUPPORTED, "needs ML-KEM in cryptography")
    def test_real_key_exchange(self):
        kex = ["mlkem768x25519-sha256", "curve25519-sha256"]
        for algorithm, kind, bits in (("ssh-ed25519", "ssh-ed25519", 256), ("rsa-sha2-512", "ssh-rsa", 2048),
                                      ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", 256)):
            r = FakeSSH("SSH-2.0-OpenSSH_10.0", kex=kex, host_keys=[algorithm]).scan()
            self.assertEqual(r["ssh"]["pq_handshake"], {"method": kex[0], "verified": True, "host_key": kind,
                                                        "host_key_bits": bits, "error": None})
            self.assertEqual(r["assessment"]["grade"], "A")
        self.assertTrue(FakeSSH("SSH-2.0-odd  ", kex=kex).scan()["ssh"]["pq_handshake"]["verified"])  # blanks are signed too
        r = FakeSSH("SSH-2.0-x", kex=kex, fault="secret").scan()
        self.assertIn("shared secrets differ", r["ssh"]["pq_handshake"]["error"])
        self.assertEqual((r["assessment"]["grade"], r["assessment"]["features"][0]["status"]), ("B", "partial"))
        self.assertEqual(r["assessment"]["verdict"], "Partly quantum-safe")
        r = FakeSSH("SSH-2.0-x", kex=kex, fault="close").scan()
        self.assertEqual((r["ssh"]["pq_handshake"]["verified"], r["assessment"]["grade"]), (False, "B"))
        r = FakeSSH("SSH-2.0-x", kex=kex, host_keys=["ssh-mldsa44-ed25519"]).scan()       # cannot be checked: no penalty
        self.assertEqual((r["ssh"]["pq_handshake"]["verified"], r["assessment"]["grade"]), (None, "A+"))
        r = FakeSSH("SSH-2.0-x", kex=kex, host_keys=["rsa-sha2-512"], rsa_bits=1024).scan()
        self.assertEqual(r["assessment"]["grade"], "B")
        self.assertIn("RSA host key below 2048 bits (1024)", [f["title"] for f in r["assessment"]["findings"]])

    def test_both_directions(self):
        r = FakeSSH("SSH-2.0-x", kex=["curve25519-sha256"], client_ciphers=["aes256-gcm@openssh.com", "arcfour"],
                    client_macs=["hmac-md5"]).scan()
        self.assertEqual([c["name"] for c in r["ssh"]["ciphers"]], ["aes256-gcm@openssh.com", "arcfour"])
        self.assertEqual([m["weak"] for m in r["ssh"]["macs"]], ["", "MD5"])
        self.assertEqual(r["assessment"]["grade"], "F")

    def test_ssh1_and_not_ssh(self):
        self.assertEqual(FakeSSH("SSH-1.5-ancient").scan()["assessment"]["grade"], "F")
        plain = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=lambda: plain.accept()[0].sendall(b"220 ftp ready\r\n" * 30), daemon=True).start()
        r = Scanner("127.0.0.1", plain.getsockname()[1], timeout=2, allow_private=True, proto="ssh").run()
        plain.close()
        self.assertEqual(r["status"], "error")


class FakeIKE:
    """Minimal IKEv2 responder with a fixed policy, written independently of the
    scanner's own parser so the two check each other. guarded: treat half-open connections as
    strongSwan does (from the third on ask for a cookie, from the fifth on say nothing)."""

    def __init__(self, groups=(31, 14), addke=(), encr=(20,), version=0x20, ppk=False, guarded=False):
        self.guarded, self.half_open, self.cookies = guarded, 0, 0
        self.groups, self.addke, self.encr, self.version, self.ppk = groups, addke, encr, version, ppk
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    @staticmethod
    def _payloads(data):
        kind, pos, out = data[16], 28, {}
        while kind and pos < len(data):
            nxt, _, length = struct.unpack("!BBH", data[pos:pos + 4])
            out.setdefault(kind, data[pos + 4:pos + length])
            kind, pos = nxt, pos + length
        return out

    @staticmethod
    def _proposals(sa):
        pos, out = 0, []
        while pos < len(sa):
            _, _, plen, _num, _, spi, count = struct.unpack("!BBHBBBB", sa[pos:pos + 8])
            tpos, transforms = pos + 8 + spi, []
            for _ in range(count):
                _, _, tlen, ttype, _, tid = struct.unpack("!BBHBBH", sa[tpos:tpos + 8])
                keylen = struct.unpack("!H", sa[tpos + 10:tpos + 12])[0] if tlen == 12 else None
                transforms.append((ttype, tid, keylen))
                tpos += tlen
            out.append(transforms)
            pos += plen
        return out

    def _choose(self, proposals):
        for number, transforms in enumerate(proposals, 1):
            pick = {}
            for ttype, allowed in ((1, self.encr), (4, self.groups), (6, self.addke)):
                offered = [t for t in transforms if t[0] == ttype]
                match = next((t for t in offered if t[1] in allowed), None)
                if offered and not match:
                    break
                if match:
                    pick[ttype] = match
            else:
                if 1 in pick and 4 in pick:
                    prf = next(t for t in transforms if t[0] == 2)
                    integ = next((t for t in transforms if t[0] == 3), None)
                    return number, [pick[1], prf] + ([integ] if integ else []) + [pick[4]] + ([pick[6]] if 6 in pick else [])
        return None, None

    def _reply(self, request, chain):
        body = b""
        for index, (kind, data) in enumerate(chain):
            nxt = chain[index + 1][0] if index + 1 < len(chain) else 0
            body += struct.pack("!BBH", nxt, 0, 4 + len(data)) + data
        return (request[:8] + os.urandom(8) + struct.pack("!BBBBII", chain[0][0], self.version, 34, 0x20, 0, 28 + len(body))
                + body)

    def _serve(self):
        while True:
            try:
                data, peer = self.sock.recvfrom(8192)
            except OSError:
                return
            notify = lambda kind, extra=b"": (41, struct.pack("!BBH", 0, 0, kind) + extra)
            if self.version != 0x20:
                self.sock.sendto(self._reply(data, [notify(5)]), peer)
                continue
            payloads = self._payloads(data)
            if self.guarded and self.half_open >= 5:
                continue
            cookie = hashlib.sha256(data[:8] + payloads[40]).digest()
            if self.guarded and self.half_open >= 3 and payloads.get(41, b"")[4:] != cookie:
                self.cookies += 1
                self.sock.sendto(self._reply(data, [notify(16390, cookie)]), peer)
                continue
            number, chosen = self._choose(self._proposals(payloads[33]))
            ke_group = struct.unpack("!H", payloads[34][:2])[0]
            if chosen is None:
                chain = [notify(14)]
            elif ke_group != next(t[1] for t in chosen if t[0] == 4):
                chain = [notify(17, struct.pack("!H", next(t[1] for t in chosen if t[0] == 4)))]
            else:
                self.half_open += 1
                transforms = b""
                for index, (ttype, tid, keylen) in enumerate(chosen):
                    attrs = struct.pack("!HH", 0x800E, keylen) if keylen else b""
                    transforms += struct.pack("!BBHBBH", 0 if index == len(chosen) - 1 else 3, 0, 8 + len(attrs),
                                              ttype, 0, tid) + attrs
                sa = struct.pack("!BBHBBBB", 0, 0, 8 + len(transforms), number, 1, 0, len(chosen)) + transforms
                chain = [(33, sa), (34, payloads[34]), (40, os.urandom(32)), notify(16430)]
                chain += [notify(16438)] if 6 in [t[0] for t in chosen] else []
                chain += [notify(16435)] if self.ppk else []
                chain += [(43, bytes.fromhex("882fe56d6fd20dbc2251613b2ebe5beb"))]
            self.sock.sendto(self._reply(data, chain), peer)

    def scan(self):
        try:
            return Scanner("127.0.0.1", self.port, timeout=1, allow_private=True, proto="ike").run()
        finally:
            self.sock.close()


class IKETests(unittest.TestCase):
    @staticmethod
    def names(items):
        return [i["name"] for i in items if i["supported"]]

    def test_mlkem_gateway(self):
        r = FakeIKE(addke=(36,), ppk=True).scan()
        self.assertEqual(r["status"], "ok", r.get("error"))
        ike = r["ike"]
        self.assertEqual(self.names(ike["groups"]), ["curve25519", "modp2048"])
        self.assertEqual(self.names(ike["mlkem"]), ["ml-kem-768"])
        self.assertEqual(ike["negotiated"]["additional_key_exchange"], "ml-kem-768")
        self.assertEqual(ike["negotiated"]["encryption"], "AES-GCM-16-256")
        self.assertTrue(ike["ppk"] and ike["intermediate"] and not ike["accepts_3des"])
        self.assertEqual(ike["vendor_ids"], ["strongSwan"])
        a = r["assessment"]
        self.assertEqual((a["grade"], a["key_exchange"], a["default_group"]), ("A", "pq", "curve25519 + ml-kem-768"))
        self.assertEqual({f["id"]: f["status"] for f in a["features"]},
                         {"ike_addke": "yes", "ike_intermediate": "yes", "ike_ppk": "yes", "sym256": "yes"})

    def test_gateway_that_wants_its_cookie_back(self):
        gateway = FakeIKE(groups=(31, 14), addke=(35, 36, 37), encr=(20, 3), guarded=True)
        r = gateway.scan()
        self.assertEqual(self.names(r["ike"]["groups"]), ["curve25519", "modp2048"])
        self.assertEqual(self.names(r["ike"]["mlkem"]), ["ml-kem-768", "ml-kem-1024", "ml-kem-512"])
        self.assertTrue(r["ike"]["accepts_3des"])
        self.assertEqual((gateway.half_open, gateway.cookies), (4, 1))

    def test_classical_gateway(self):
        r = FakeIKE(groups=(19, 14)).scan()
        self.assertEqual(self.names(r["ike"]["groups"]), ["ecp256", "modp2048"])   # needs the INVALID_KE retry
        self.assertEqual(r["ike"]["negotiated"]["group"], "ecp256")
        self.assertEqual(self.names(r["ike"]["mlkem"]), [])
        self.assertEqual((r["assessment"]["grade"], r["assessment"]["verdict"]), ("C", "Not quantum-safe"))

    def test_weak_gateway(self):
        r = FakeIKE(groups=(2,), encr=(3, 12)).scan()
        self.assertEqual(self.names(r["ike"]["groups"]), ["modp1024"])
        self.assertTrue(r["ike"]["accepts_3des"])
        self.assertEqual(r["assessment"]["grade"], "D")

    def test_groups_from_untrusted_parameters(self):
        for group, name in ((1, "modp768"), (22, "modp1024s160")):
            r = FakeIKE(groups=(31, group)).scan()
            self.assertEqual([g["name"] for g in r["ike"]["groups"] if g["supported"]], ["curve25519", name])
            self.assertEqual(r["assessment"]["grade"], "D")

    def test_ikev1_and_silence(self):
        r = FakeIKE(version=0x10).scan()
        self.assertEqual((r["ike"]["ike_version"], r["assessment"]["grade"]), ("IKEv1", "D"))
        quiet = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        quiet.bind(("127.0.0.1", 0))
        r = Scanner("127.0.0.1", quiet.getsockname()[1], timeout=0.3, allow_private=True, proto="ike").run()
        quiet.close()
        self.assertEqual(r["status"], "error")
        self.assertIn("no IKEv2 answer", r["error"])

    def test_cli_requires_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(main(["ssh://a.example", "ike://b.example", "-o", os.path.join(tmp, "r.json")]), 2)


class InventoryTests(unittest.TestCase):
    """tools/cbom_schema.py checks the documents against the official CycloneDX schema."""

    def test_tls_result(self):
        result = dict(fake_result([0x11EC, 0x001D], 0x11EC, suites12=(0xC030, 0x000A)),
                      target="x.example", status="ok", scanned_at="2026-06-01T00:00:00+00:00")
        result["tls12"].update(version="TLS 1.2", curves=["x25519"])
        result["certificate"]["chain"][0].update(subject_cn="x", subject="CN=x", issuer="CN=ca", sha256="ab" * 32,
                                                 not_before="2026-01-01T00:00:00+00:00")
        result["assessment"] = assess.assess(result)
        report = {"generated_at": "2026-06-01T00:00:00+00:00", "scanner_version": "1",
                  "results": [result, dict(result, target="y.example:8443"), {"target": "lost.example", "status": "error"}]}
        doc = cbom(report)
        parts = {c["bom-ref"]: c for c in doc["components"]}
        level = {c["name"]: c["cryptoProperties"]["algorithmProperties"].get("nistQuantumSecurityLevel")
                 for c in doc["components"] if c["cryptoProperties"]["assetType"] == "algorithm"}
        self.assertEqual((doc["specVersion"], [s["name"] for s in doc["services"]]), ("1.6", ["x.example", "y.example:8443"]))
        self.assertEqual([level[n] for n in ("X25519MLKEM768", "x25519", "AES-256-GCM", "3DES-CBC", "SHA-384")], [3, 0, 5, 0, 4])
        self.assertEqual(parts["algorithm/block-cipher/3DES-CBC"]["properties"], [{"name": "qguard:weak", "value": "DES/3DES"}])
        self.assertEqual(sum(ref.startswith("certificate/") for ref in parts), 1)          # shared by both services
        self.assertEqual(cbom({"results": [result]})["metadata"]["tools"]["components"][0]["version"], __version__)
        defined = set(parts) | {s["bom-ref"] for s in doc["services"]}
        self.assertEqual(len(defined), len(doc["components"]) + len(doc["services"]))
        self.assertEqual(len({d["ref"] for d in doc["dependencies"]}), len(doc["dependencies"]))
        for entry in doc["dependencies"]:
            self.assertLessEqual({entry["ref"], *entry["dependsOn"]}, defined)

    def test_command_line_writes_ssh_inventory(self):
        server = FakeSSH("SSH-2.0-x", kex=["mlkem768x25519-sha256", "sntrup761x25519-sha512", "diffie-hellman-group14-sha1"])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "new", "inventory.cdx.json")
            code = main(["ssh://127.0.0.1:%d" % server.port, "--protocols", "ssh", "--any-port", "--allow-private", "--cbom", path])
            with open(path) as handle:
                doc = json.load(handle)
        self.assertEqual((code, doc["bomFormat"], len(doc["services"])), (0, "CycloneDX", 1))
        found = {c["name"]: c for c in doc["components"]}
        algorithm = lambda name: found[name]["cryptoProperties"]["algorithmProperties"]  # noqa: E731
        self.assertEqual(algorithm("mlkem768x25519-sha256")["nistQuantumSecurityLevel"], 3)
        self.assertNotIn("nistQuantumSecurityLevel", algorithm("sntrup761x25519-sha512"))       # NIST never rated it
        self.assertEqual(found["diffie-hellman-group14-sha1"]["properties"], [{"name": "qguard:weak", "value": "SHA-1"}])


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

    def test_post_quantum_handshake_result(self):
        def graded(handshake):
            r = fake_result(groups=(0x11EC, 29), default=0x11EC)
            r["tls13"]["pq_handshake"] = handshake
            return assess.assess(r)
        ok = graded({"group": "X25519MLKEM768", "verified": True, "error": None})
        self.assertEqual(ok["grade"], "A")
        self.assertIn("Verified by a completed handshake", ok["features"][0]["detail"])
        bad = graded({"group": "X25519MLKEM768", "verified": False, "error": "alert: handshake_failure"})
        self.assertEqual((bad["grade"], bad["features"][0]["status"]), ("B", "partial"))
        self.assertEqual(graded({"group": "X25519MLKEM768", "verified": None, "error": "timeout"})["grade"], "A")
        self.assertEqual(graded(None)["grade"], "A")

    def test_feature_checklist(self):
        def status(result):
            a = assess.assess(result)
            self.assertTrue(all(len(f["what"]) > 60 and f["detail"] for f in a["features"]))
            return {f["id"]: f["status"] for f in a["features"]}
        pq = status(fake_result(groups=(0x11EC, 0x001D), default=0x11EC))
        self.assertEqual((pq["pq_kex"], pq["hybrid"], pq["pq_default"], pq["tls13"], pq["pq_auth"]),
                         ("yes", "yes", "partial", "yes", "no"))
        self.assertEqual((pq["forward_secrecy"], pq["sym256"], pq["hash384"]), ("yes", "yes", "yes"))
        full = status(fake_result(groups=(0x0201,), default=0x0201, pq_cert=True))
        self.assertEqual((full["pq_kex"], full["hybrid"], full["pq_auth"]), ("yes", "no", "yes"))
        old = status(fake_result(protocols=("TLS 1.2",), suites12=(0xC02F, 0x002F)))
        self.assertEqual((old["pq_kex"], old["tls13"], old["forward_secrecy"], old["sym256"]),
                         ("no", "no", "partial", "no"))

    def test_mlkem_parameter_set(self):
        def check(**kw):
            a = assess.assess(fake_result(**kw))
            return a, {f["id"]: f["status"] for f in a["features"]}, [f["title"] for f in a["findings"]]
        a, f, titles = check(groups=(0x0200, 0x001D), default=0x0200)
        self.assertEqual((a["grade"], f["mlkem_level"], f["cnsa2"]), ("B", "partial", "no"))
        self.assertIn("Only ML-KEM-512 is offered", titles)
        a, f, titles = check(groups=(0x0200, 0x11EC, 0x001D), default=0x0200)
        self.assertEqual(a["grade"], "B")
        self.assertIn("Server prefers ML-KEM-512", titles)
        a, f, titles = check(groups=(0x11EC, 0x001D), default=0x11EC)
        self.assertEqual((a["grade"], f["mlkem_level"], f["cnsa2"]), ("A", "yes", "no"))
        self.assertIn("Key exchange strength: ML-KEM-768 (NIST category 3)", titles)
        a, f, titles = check(groups=(0x11ED, 0x11EC, 0x001D), default=0x11EC)
        self.assertEqual((a["grade"], f["cnsa2"]), ("A", "partial"))
        a, f, titles = check(groups=(0x11ED, 0x001D), default=0x11ED)
        self.assertEqual((a["grade"], f["cnsa2"]), ("A", "yes"))
        a, f, titles = check(groups=(0x0202,), default=0x0202)      # pure ML-KEM is noted, not penalised
        self.assertEqual((a["grade"], f["cnsa2"], f["hybrid"]), ("A", "yes", "no"))
        a, f, titles = check(groups=(0x001D,), default=0x001D)
        self.assertEqual((f["mlkem_level"], f["cnsa2"]), ("no", "no"))

    def test_mixed_certificate_chain(self):
        """A post-quantum leaf under a classical intermediate is only partly safe, and the report says which link is not."""
        r = fake_result(groups=(0x11EC, 0x001D), default=0x11EC, pq_cert=True)
        r["certificate"]["chain"].append({"subject_cn": "Old CA", "key_type": "RSA", "key_bits": 4096,
                                          "key_post_quantum": False, "signature_algorithm": "sha384WithRSAEncryption",
                                          "signature_post_quantum": False, "self_signed": False, "is_ca": True})
        a = assess.assess(r)
        self.assertEqual((a["authentication"], a["grade"]), ("partial", "A"))
        detail = next(f["detail"] for f in a["findings"] if "Partially post-quantum" in f["title"])
        self.assertTrue(detail.endswith("Still classical: intermediate Old CA (RSA key, signed with sha384WithRSAEncryption)."), detail)
        auth = next(f for f in a["features"] if f["id"] == "pq_auth")
        self.assertEqual(auth["status"], "partial")
        self.assertTrue(auth["detail"].startswith("1 of 2 certificate(s) sent are post-quantum: leaf "), auth["detail"])

    def test_verdicts(self):
        a = assess.assess(fake_result(groups=(0x11EC, 0x001D), default=0x11EC))
        self.assertEqual((a["verdict"], a["key_exchange"], a["authentication"]),
                         ("Quantum-safe key exchange", "pq", "classical"))
        c = assess.assess(fake_result(groups=(0x001D,), default=0x001D))
        self.assertEqual(c["verdict"], "Not quantum-safe")
        self.assertEqual(c["findings"][0]["severity"], "bad")


class AdviceTests(unittest.TestCase):
    """Each setting was tried on the real server; TESTING.md says how."""

    @staticmethod
    def advise(groups=(0x001D,), default=0x001D, protocols=("TLS 1.2", "TLS 1.3"), stack=None, **facts):
        result = dict(fake_result(groups, default, protocols), **facts)
        if stack is not None:
            result["http"] = {"status": 200, "stack": stack}
        found = assess.assess(result)["advice"]
        return found and (found["text"], [s["software"] for s in found["settings"]], found["source"])

    def test_only_when_ml_kem_is_missing(self):
        self.assertIsNone(self.advise([0x11EC, 0x001D], 0x11EC))
        self.assertIsNotNone(self.advise([0x11EC, 0x001D], 0x001D))           # offered, but browsers do not get it
        self.assertIsNotNone(self.advise([0x6399, 0x001D], 0x6399))           # draft Kyber only
        cut_off = dict(version=None, group=None, kind=None, large_hello="ok", error="alert: handshake_failure")
        self.assertIsNone(self.advise([0x11EC], 0x11EC, modern_client=cut_off))   # another problem; its finding explains it

    def test_settings_fit_the_server(self):
        software = lambda **facts: self.advise(**facts)[1]  # noqa: E731
        self.assertEqual(software(), ["nginx", "Apache", "HAProxy", "Caddy"])
        self.assertEqual(software(stack=["Apache httpd"]), ["Apache"])
        self.assertEqual(software(stack=["OpenResty (nginx)"]), ["nginx"])
        self.assertEqual(software(stack=["Microsoft IIS"]), [])
        self.assertEqual(software(service="SMTP STARTTLS"), ["Postfix"])
        self.assertEqual(software(port=993), ["Dovecot"])
        self.assertEqual(software(service="LDAP StartTLS"), [])
        text, settings, source = self.advise(stack=["Cloudflare", "nginx"])
        self.assertTrue(text.startswith("Cloudflare answers for this site"))
        self.assertEqual((settings, source), ([], None))
        self.assertTrue(self.advise(protocols=("TLS 1.2",))[0].startswith("Turn on TLS 1.3 first"))

    def test_same_groups_everywhere(self):
        wanted = ["x25519mlkem768", "x25519", "p-256", "secp384r1"]
        for entry in advice.WEB + advice.SMTP + advice.MAILBOX:
            found = re.findall("x25519mlkem768|x25519|prime256v1|secp256r1|secp384r1", entry["setting"].lower())
            self.assertEqual([re.sub("prime256v1|secp256r1", "p-256", g) for g in found], wanted, entry["software"])

    def test_ssh_and_ikev2(self):
        old = FakeSSH("SSH-2.0-OpenSSH_8.9p1", kex=["curve25519-sha256"]).scan()["assessment"]["advice"]
        self.assertEqual([s["setting"] for s in old["settings"]], ["KexAlgorithms ^mlkem768x25519-sha256"])
        self.assertEqual(FakeSSH("SSH-2.0-Cisco-1.25", kex=["curve25519-sha256"]).scan()["assessment"]["advice"]["settings"], [])
        self.assertIsNone(FakeSSH("SSH-2.0-x", kex=["mlkem768x25519-sha256"]).scan()["assessment"]["advice"])
        self.assertIsNone(FakeIKE(addke=(36,)).scan()["assessment"]["advice"])
        self.assertTrue(FakeIKE(version=0x10).scan()["assessment"]["advice"]["text"].startswith("Move to IKEv2 first"))


class BrowserViewTests(unittest.TestCase):
    """What browsers really get, and keys that are breakable without a quantum computer."""

    CLIENT = {"version": "TLS 1.3", "group": "X25519MLKEM768", "kind": "pq-hybrid", "large_hello": "ok", "error": None}
    CLASSICAL = dict(CLIENT, group="x25519", kind="classical")
    H3 = {"port": 443, "group": "X25519MLKEM768", "kind": "pq-hybrid", "error": None}

    def look(self, tls12=None, cert=None, ca=None, **changes):
        r = fake_result(groups=(0x11EC, 0x11ED, 0x001D), default=0x11EC)
        r.update(address="192.0.2.1", modern_client=self.CLIENT, key_reuse=False, other_addresses=None, http3=self.H3,
                 http={"status": 200, "hsts": "x", "http3": True})
        r["tls12"].update({"downgrade_marker": True, "curves": ["x25519"], "kex_signature": "rsa_pss_rsae_sha256"}, **tls12 or {})
        chain = r["certificate"]["chain"]
        if ca is not None:
            chain.append(dict(chain[0], subject_cn="CA", **ca))
        chain[0].update(cert or {})
        r["tls13"].update(changes.pop("tls13", {}))
        r.update(changes)
        a = assess.assess(r)
        return (a["grade"], [f["title"] for f in a["findings"] if f["severity"] in ("warn", "bad")],
                {f["id"]: f["status"] for f in a["features"]})

    def test_healthy(self):
        grade, titles, status = self.look()
        self.assertEqual((grade, titles), ("A", []))
        self.assertEqual((status["pq_default"], status["large_hello"], status["http3_pq"]), ("partial", "yes", "yes"))

    def test_plain_answer(self):
        def says(**changes):
            r = fake_result(groups=(0x11EC, 0x001D), default=0x11EC, suites12=changes.pop("suites12", (0xC030,)),
                            pq_cert=changes.pop("pq_cert", False))
            r.update({"modern_client": self.CLIENT, "http": {"status": 200, "http3": True}, "http3": self.H3})
            r.update(changes)
            a = assess.assess(r)
            return a["answer"]["value"], a["answer"]["text"]
        none = fake_result(groups=(0x001D,), default=0x001D)["tls13"]
        self.assertEqual(says(), ("yes", "Yes, for current browsers"))
        self.assertEqual(says(http=None), ("yes", "Yes, for current clients"))
        self.assertEqual(says(pq_cert=True), ("yes", "Yes"))
        self.assertEqual(says(modern_client=self.CLASSICAL), ("partly", "Partly"))
        self.assertEqual(says(http3=dict(self.H3, group="x25519", kind="classical")), ("partly", "Partly"))
        self.assertEqual(says(modern_client=self.CLASSICAL, tls13=none), ("no", "No"))
        self.assertEqual(says(suites12=(0xC030, 0x0002)), ("partly", "Partly, and insecure today"))
        self.assertEqual(says(suites12=(0xC030, 0x0002), modern_client=self.CLASSICAL), ("no", "No, and insecure today"))

    def test_says_what_it_cannot_see(self):
        def limits(stack):
            r = fake_result(groups=(0x11EC,), default=0x11EC)
            r["http"] = {"status": 200, "stack": stack}
            return assess.assess(r)["limits"]
        self.assertRegex(limits(["Cloudflare", "nginx"])[0], r"^Cloudflare answers visitors for this site\. .* cannot be seen from outside")
        self.assertRegex(limits(["nginx"])[0], "^If a proxy or load balancer answers here")
        self.assertRegex(limits([])[1], "^Only this one address was checked")
        self.assertNotIn("cannot be decrypted", json.dumps(assess.assess(fake_result(groups=(0x11EC,), default=0x11EC))))

    def test_browsers_not_reached(self):
        grade, titles, _ = self.look(modern_client=self.CLASSICAL)
        self.assertEqual((grade, titles), ("B", ["Server prefers a classical group"]))
        only_1024 = {"groups": [{"name": "SecP384r1MLKEM1024", "kind": "pq-hybrid", "supported": True}],
                     "selected_pq_first": "SecP384r1MLKEM1024"}
        grade, titles, status = self.look(modern_client=self.CLASSICAL, tls13=only_1024)
        self.assertEqual((grade, titles), ("B", ["Current browsers get a classical key exchange"]))
        self.assertEqual((status["cnsa2"], status["pq_default"]), ("yes", "no"))
        refused = {"version": None, "group": None, "kind": None, "large_hello": "ok", "error": "alert: handshake_failure"}
        self.assertEqual(self.look(modern_client=refused)[:2], ("B", ["Current browsers cannot connect"]))
        unknown = dict(refused, large_hello=None, error="timeout")                         # not measured: no penalty
        self.assertEqual(self.look(modern_client=unknown)[:2], ("A", []))

    def test_large_hello(self):
        for value, title, status in (("split", "Breaks when the ClientHello arrives in pieces", "partial"),
                                     ("size", "Rejects a ClientHello with an ML-KEM key share", "no")):
            grade, titles, features = self.look(modern_client=dict(self.CLIENT, large_hello=value))
            self.assertEqual((grade, titles, features["large_hello"]), ("B", [title], status))

    def test_http3_and_other_addresses(self):
        classical = dict(self.H3, group="x25519", kind="classical")
        self.assertEqual(self.look(http3=classical)[:2], ("B", ["Post-quantum protection is lost over HTTP/3"]))
        silent = dict(self.H3, group=None, kind=None, error="no answer")
        self.assertEqual(self.look(http3=silent)[:2], ("A", []))
        other = {"address": "192.0.2.2", "answered": True, "group": "x25519", "kind": "classical", "error": None}
        self.assertEqual(self.look(other_addresses=[other])[:2], ("B", ["Server addresses are set up differently"]))
        gone = dict(other, answered=False, group=None, kind=None)                          # unreachable says nothing
        self.assertEqual(self.look(other_addresses=[gone])[0], "A")

    def test_verdict_is_about_the_visitors(self):
        def verdict(**kw):
            r = fake_result(groups=(0x11EC, 0x001D), default=0x11EC)
            r.update(address="192.0.2.1", modern_client=self.CLIENT, http3=None, other_addresses=None, key_reuse=False)
            r["tls13"].update(kw.pop("tls13", {}))
            r.update(kw)
            a = assess.assess(r)
            self.assertEqual(a["grade"], "B")
            return a["verdict"], a["summary"]
        failed = {"pq_handshake": {"group": "X25519MLKEM768", "verified": False, "error": "x"}}
        for kw, words in ((dict(modern_client=dict(self.CLIENT, large_hello="size")), "offered but does not complete"),
                          (dict(tls13=failed), "offered but does not complete"),
                          (dict(modern_client=self.CLASSICAL), "browsers get a classical one"),
                          (dict(http3=dict(self.H3, group="x25519", kind="classical")), "stay classical")):
            name, summary = verdict(**kw)
            self.assertEqual(name, "Partly quantum-safe")
            self.assertIn(words, summary)
        self.assertEqual(verdict(modern_client=dict(self.CLIENT, large_hello="split"))[0], "Quantum-safe key exchange")

    def test_warnings_without_grade_change(self):
        self.assertEqual(self.look(key_reuse=True)[:2], ("A", ["Key exchange keys are reused"]))
        self.assertEqual(self.look(tls12={"downgrade_marker": False})[:2], ("A", ["Downgrade protection is missing"]))
        groups = [{"name": "X25519MLKEM768", "kind": "pq-hybrid", "supported": True, "verified": True},
                  {"name": "SecP384r1MLKEM1024", "kind": "pq-hybrid", "supported": True, "verified": False}]
        grade, titles, status = self.look(tls13={"groups": groups})
        self.assertEqual((grade, titles, status["pq_kex"]), ("A", ["Advertised but not working: SecP384r1MLKEM1024"], "partial"))

    def test_classically_breakable_keys(self):
        for expected, kw in (("A", dict(tls12={"dh_bits": 2048})), ("B", dict(tls12={"dh_bits": 1024})),
                             ("F", dict(tls12={"dh_bits": 512})), ("B", dict(cert={"key_bits": 1024})),
                             ("F", dict(cert={"key_bits": 512})),
                             ("B", dict(cert={"signature_algorithm": "sha1WithRSAEncryption"})),
                             ("B", dict(ca={"key_bits": 1024})),
                             ("A", dict(ca={"signature_algorithm": "sha1WithRSAEncryption", "self_signed": True})),
                             ("B", dict(tls12={"ciphers": [registry.describe_cipher(0x009D)]})),
                             ("A", dict(tls12={"ciphers": [registry.describe_cipher(c) for c in (0xC030, 0x009D)]}))):
            self.assertEqual(self.look(**kw)[0], expected, kw)

    def test_certificate_problem(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        day = datetime.timedelta(days=1)
        leaf = {"self_signed": False, "not_before": (now - day).isoformat(), "not_after": (now + day).isoformat(),
                "san": ["*.example.com"], "subject_cn": None}
        self.assertIsNone(certinfo.problem(leaf, "www.example.com"))
        self.assertEqual(certinfo.problem(leaf, "a.b.example.com"), "certificate is not valid for a.b.example.com")
        self.assertEqual(certinfo.problem(dict(leaf, self_signed=True), "www.example.com"), "self-signed certificate")
        self.assertEqual(certinfo.problem(dict(leaf, not_after=(now - day).isoformat()), "www.example.com"),
                         "certificate has expired")


class LoopbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pem = make_cert(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def scan(self, configure=None, smtp=False):
        server = LoopbackServer(self.pem, configure, smtp)
        try:
            return Scanner("localhost", server.port, timeout=5, allow_private=True,
                           proto="smtp" if smtp else "tls").run()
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
            if tls13.SUPPORTED:
                self.assertEqual(r["tls13"]["pq_handshake"], {"group": "X25519MLKEM768", "verified": True, "error": None})
                self.assertEqual(r["connection"]["group"], "X25519MLKEM768")
                self.assertTrue(any(f["title"] == "Post-quantum handshake verified with X25519MLKEM768"
                                    for f in r["assessment"]["findings"]))
            self.assertEqual(r["tls13"]["selected_pq_first"], "X25519MLKEM768")
            self.assertEqual(r["assessment"]["key_exchange"], "pq")
            self.assertEqual(r["assessment"]["grade"], "B")     # untrusted cert caps it
        else:
            self.assertEqual(r["assessment"]["key_exchange"], "classical")

    @needs_mlkem
    def test_post_quantum_handshake(self):
        """A real key exchange: decrypting the reply proves both sides derived the same secret.
        Python's ssl module cannot pin a server to the other ML-KEM groups, so only the default is tested here."""
        server = LoopbackServer(self.pem)
        try:
            got = tls13.handshake("127.0.0.1", server.port, "localhost", 0x11EC, timeout=5)
        finally:
            server.close()
        self.assertEqual((got["group"], len(got["certs"])), ("X25519MLKEM768", 1))
        server = LoopbackServer(self.pem, lambda ctx: ctx.set_ecdh_curve("prime256v1"))
        try:
            with self.assertRaises((ValueError, OSError)):
                tls13.handshake("127.0.0.1", server.port, "localhost", 0x11EC, timeout=5)
        finally:
            server.close()

    def faulty(self, fault):
        """Scan a healthy server through a proxy with one fault."""
        server = LoopbackServer(self.pem)
        proxy = FaultyProxy(server.port, fault)
        try:
            return Scanner("localhost", proxy.port, timeout=3, allow_private=True).run()
        finally:
            proxy.close()
            server.close()

    @staticmethod
    def titles(result):
        return [f["title"] for f in result["assessment"]["findings"]]

    @needs_mlkem
    def test_large_hello_faults(self):
        r = self.faulty("reads-once")
        self.assertEqual((r["modern_client"]["large_hello"], r["tls13"]["pq_handshake"]["verified"]), ("split", True))
        self.assertIn("Breaks when the ClientHello arrives in pieces", self.titles(r))
        r = self.faulty("drops-large")
        self.assertEqual((r["modern_client"]["large_hello"], r["tls13"]["pq_handshake"]["verified"]), ("size", False))
        self.assertIn("Rejects a ClientHello with an ML-KEM key share", self.titles(r))

    @needs_mlkem
    def test_mail_servers_and_unknown_names_are_not_blamed(self):
        r = self.faulty("not-http")
        self.assertEqual((r["modern_client"]["error"], r["tls13"]["pq_handshake"]["verified"], r["http"]), (None, True, None))
        self.assertNotIn("Current browsers cannot connect", self.titles(r))
        self.assertIn("self-signed", r["certificate"]["trust_error"].replace("self signed", "self-signed"))
        r = self.faulty("no-name")
        self.assertEqual((r["modern_client"]["large_hello"], r["modern_client"]["group"], r["tls13"]["pq_handshake"]["verified"]),
                         ("ok", None, None))
        self.assertNotIn("Rejects a ClientHello with an ML-KEM key share", self.titles(r))
        self.assertIn("Current browsers cannot connect", self.titles(r))
        self.assertEqual(r["assessment"]["grade"], "B")

    def test_certificate_of_a_server_that_does_not_speak_http(self):
        server = LoopbackServer(self.pem)
        proxy = FaultyProxy(server.port, "not-http")
        scanner = Scanner("localhost", proxy.port, timeout=3, allow_private=True)
        scanner.address = "127.0.0.1"
        conn, cert, chain = scanner.full_handshake()
        proxy.close()
        server.close()
        self.assertEqual((cert["trusted"], len(chain), "error" in conn, scanner.alpn), (False, 1, False, []))

    @needs_mlkem
    def test_lossy_connection_is_not_blamed(self):
        self.assertEqual(self.faulty("late")["modern_client"]["large_hello"], "ok")       # two failures, then it works
        lossy, clean = self.faulty("lossy"), self.scan()
        for r in (lossy, clean):
            self.assertEqual(r["modern_client"], BrowserViewTests.CLIENT)
        for part in (self.supported, lambda r: [g["name"] for g in r["tls13"]["groups"] if g["supported"]],
                     lambda r: len(r["tls13"]["ciphers"]), lambda r: len(r["tls12"]["ciphers"]),
                     lambda r: r["tls12"]["curves"], lambda r: r["tls13"]["pq_handshake"], lambda r: r["certificate"]["trusted"]):
            self.assertEqual(part(lossy), part(clean))

    def test_one_failure_is_not_enough(self):
        def attempts(*outcomes, failures=0):
            scanner, left = Scanner("localhost", 443), list(outcomes)

            def exchange(**_):
                outcome = left.pop(0)
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome
            scanner._exchange = exchange
            return scanner.verify_group(0x11EC, failures), len(left)
        lost, refused = OSError("connection lost"), tls13.HandshakeError("server sent an alert", alert=40)
        self.assertEqual(attempts(lost, lost, "done"), (("done", None), 0))
        self.assertEqual(attempts(lost, lost, lost, "too late"), ((None, "connection lost"), 1))
        self.assertEqual(attempts(refused, refused, "too late"), ((None, "server sent an alert"), 1))    # it answered, twice
        self.assertEqual(attempts(lost, "too late", failures=2), ((None, "connection lost"), 1))

    def test_certificate_is_judged_without_the_tls_library(self):
        """A server the local OpenSSL cannot talk to must not skip the trust check."""
        server = LoopbackServer(self.pem)
        scanner = Scanner("localhost", server.port, timeout=3, allow_private=True)

        def unable(*_):
            raise ssl.SSLError("no common algorithms")
        scanner._wrap = unable
        try:
            r = scanner.run()
        finally:
            server.close()
        self.assertEqual((r["certificate"]["trusted"], r["certificate"]["trust_error"]), (False, "self-signed certificate"))
        self.assertIn("Certificate not trusted by the scanner", self.titles(r))

    def test_lost_web_request_is_repeated(self):
        server = LoopbackServer(self.pem)
        scanner = Scanner("localhost", server.port, timeout=3, allow_private=True)
        scanner.address, wrap, lost = "127.0.0.1", scanner._wrap, [1]

        def flaky(*args):
            if lost[0]:
                lost[0] -= 1
                raise ConnectionResetError("lost")
            return wrap(*args)
        scanner._wrap = flaky
        try:
            self.assertEqual(scanner.http()["status"], 200)
            lost[0] = 2
            self.assertIsNone(scanner.http())
        finally:
            server.close()

    @needs_mlkem
    def test_other_faults(self):
        r = self.faulty("bad-kem")
        self.assertIs(r["tls13"]["pq_handshake"]["verified"], False)
        self.assertIn("shared secrets differ", r["tls13"]["pq_handshake"]["error"])
        self.assertEqual((r["modern_client"]["large_hello"], r["certificate"]["trust_error"]), ("ok", "self-signed certificate"))
        r = self.faulty("no-marker")
        self.assertIs(r["tls12"]["downgrade_marker"], False)
        self.assertIn("Downgrade protection is missing", self.titles(r))
        r = self.faulty("reuse")
        self.assertIs(r["key_reuse"], True)
        self.assertIn("Key exchange keys are reused", self.titles(r))

    @needs_mlkem
    def test_http3_and_other_addresses(self):
        server = LoopbackServer(self.pem, alt_svc='h3=":%d"')
        classical = LoopbackServer(self.pem, lambda ctx: ctx.set_ecdh_curve("prime256v1"))
        quic = FakeQUIC(server.port, 0x001D)
        real_resolve, real_probe = scan_module._resolve, scan_module.probe
        scan_module._resolve = lambda host, port: ["127.0.0.1"]            # on some machines localhost is ::1 too
        try:
            r = Scanner("localhost", server.port, timeout=3, allow_private=True).run()
            self.assertEqual(r["http3"], {"port": server.port, "group": "x25519", "kind": "classical", "error": None})
            self.assertIn("Post-quantum protection is lost over HTTP/3", self.titles(r))
            self.assertIsNone(r["other_addresses"])
            scanner = Scanner("localhost", server.port, allow_private=True)
            for header in ('h3="other.example:443"', 'h3=":22"', None):                     # the header must not steer us
                self.assertIsNone(scanner.http3({"alt_svc": header}))
            scan_module._resolve = lambda host, port: ["127.0.0.1", "127.0.0.2"]
            scan_module.probe = lambda address, port, *args, **kw: real_probe(
                "127.0.0.1", classical.port if address == "127.0.0.2" else port, *args, **kw)
            r = Scanner("localhost", server.port, timeout=3, allow_private=True).run()
            self.assertEqual([(a["address"], a["answered"], a["group"]) for a in r["other_addresses"]],
                             [("127.0.0.2", True, "secp256r1")])
            self.assertIn("Server addresses are set up differently", self.titles(r))
        finally:
            scan_module._resolve, scan_module.probe = real_resolve, real_probe
            for item in (server, classical, quic):
                item.close()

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

    def test_smtp_starttls(self):
        r = self.scan(smtp=True)
        self.assertEqual(r["status"], "ok", r.get("error"))
        self.assertEqual((r["protocol"], r["service"]), ("starttls", "SMTP STARTTLS"))
        self.assertTrue(r["target"].startswith("smtp://localhost:"))
        self.assertEqual(self.supported(r), ["TLS 1.2", "TLS 1.3"])
        self.assertIn("x25519", {g["name"] for g in r["tls13"]["groups"] if g["supported"]})
        self.assertEqual(r["certificate"]["chain"][0]["subject_cn"], "localhost")
        self.assertIn("Postfix", r["banner"])
        self.assertIsNone(r["http"])

    def test_smtp_without_starttls(self):
        r = self.scan(smtp="plain")
        self.assertEqual(r["status"], "error")
        self.assertIn("does not offer STARTTLS", r["error"])

    def test_not_tls(self):
        plain = socket.create_server(("127.0.0.1", 0))
        try:
            r = Scanner("127.0.0.1", plain.getsockname()[1], timeout=1, allow_private=True).run()
        finally:
            plain.close()
        self.assertEqual(r["status"], "error")

    def test_server_that_drips_bytes(self):
        drip = socket.create_server(("127.0.0.1", 0))
        started = time.monotonic()

        def serve(conn):
            try:
                conn.sendall(b"\x16\x03\x03\x40\x00")        # a record of 16 KB, one byte at a time
                while time.monotonic() < started + 12:            # ends by itself if the scanner does not give up
                    time.sleep(0.05)
                    conn.sendall(b"\x02")
            except OSError:
                pass
            conn.close()

        def accept():
            try:
                while True:
                    threading.Thread(target=serve, args=(drip.accept()[0],), daemon=True).start()
            except OSError:
                pass
        threading.Thread(target=accept, daemon=True).start()
        try:
            r = Scanner("127.0.0.1", drip.getsockname()[1], timeout=0.2, allow_private=True).run()
        finally:
            drip.close()
        self.assertIn("No TLS handshake succeeded", r["error"])
        self.assertLess(time.monotonic() - started, 10)

    def test_closed_port(self):
        s = socket.create_server(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = Scanner("127.0.0.1", port, timeout=1, allow_private=True).run()
        self.assertEqual(r["status"], "error")
        self.assertIn("TCP connection", r["error"])


if __name__ == "__main__":
    unittest.main()
