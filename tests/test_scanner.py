"""Unit and loopback integration tests. Run: python -m unittest -v"""

import datetime
import hashlib
import json
import os
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from scanner import assess, registry, tlsprobe
from scanner.__main__ import main
from scanner.scan import Scanner, denied, fingerprint_stack, is_public_address, parse_target, target_key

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

    def __init__(self, pem, configure=None, smtp=False):
        self.smtp = smtp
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


def name_list(names):
    data = ",".join(names).encode()
    return struct.pack("!I", len(data)) + data


class FakeSSH:
    def __init__(self, banner, kex=(), host_keys=("ssh-ed25519",), ciphers=("aes256-gcm@openssh.com",),
                 macs=("hmac-sha2-256",)):
        payload = b"\x14" + bytes(16)
        for names in (kex, host_keys, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []):
            payload += name_list(names)
        payload += b"\x00" + bytes(4)
        pad = 8 - (len(payload) + 5) % 8 + 4
        self.reply = (b"Welcome\r\n" + banner.encode() + b"\r\n"
                      + struct.pack("!IB", len(payload) + pad + 1, pad) + payload + bytes(pad))
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.sendall(self.reply)
                conn.settimeout(2)
                try:
                    conn.recv(256)
                except OSError:
                    pass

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

    def test_ssh1_and_not_ssh(self):
        self.assertEqual(FakeSSH("SSH-1.5-ancient").scan()["assessment"]["grade"], "F")
        plain = socket.create_server(("127.0.0.1", 0))
        threading.Thread(target=lambda: plain.accept()[0].sendall(b"220 ftp ready\r\n" * 30), daemon=True).start()
        r = Scanner("127.0.0.1", plain.getsockname()[1], timeout=2, allow_private=True, proto="ssh").run()
        plain.close()
        self.assertEqual(r["status"], "error")


class FakeIKE:
    """Minimal IKEv2 responder with a fixed policy, written independently of the
    scanner's own parser so the two check each other."""

    def __init__(self, groups=(31, 14), addke=(), encr=(20,), version=0x20, ppk=False):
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
            number, chosen = self._choose(self._proposals(payloads[33]))
            ke_group = struct.unpack("!H", payloads[34][:2])[0]
            if chosen is None:
                chain = [notify(14)]
            elif ke_group != next(t[1] for t in chosen if t[0] == 4):
                chain = [notify(17, struct.pack("!H", next(t[1] for t in chosen if t[0] == 4)))]
            else:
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


class WebApiTests(unittest.TestCase):
    HEADERS = {"origin": "https://scan.example", "host": "scan.example"}

    def setUp(self):
        from scanner import webapi
        self.api = webapi
        webapi._hits.clear(); webapi._cache.clear(); webapi._used.clear()
        self.scanned = []

    def fake_scan(self, target, timeout=0, allow_private=False):
        self.scanned.append(target)
        return {"target": target, "status": "ok"}

    def solve(self):
        info = self.api.handle("GET", {}, b"", "198.51.100.1")[1]
        nonce = 0
        while self.api.leading_zero_bits(hashlib.sha256(
                ("%s:%d" % (info["challenge"], nonce)).encode()).digest()) < info["difficulty"]:
            nonce += 1
        return info["challenge"], str(nonce)

    def post(self, target, work=None, headers=None, ip="198.51.100.1", **extra):
        challenge, nonce = work or self.solve()
        extra.setdefault("captcha_id", self.api.captcha.sign(self.api._secret, "ACDEF"))
        extra.setdefault("captcha", "ac def")       # case and spaces are forgiven
        body = json.dumps(dict(target=target, challenge=challenge, nonce=nonce, **extra)).encode()
        return self.api.handle("POST", self.HEADERS if headers is None else headers, body, ip, scanner=self.fake_scan)

    def test_scan_and_cache(self):
        status, out = self.post("https://Example.com/")
        self.assertEqual((status, out["result"]["target"], out["cached"]), (200, "example.com", False))
        status, out = self.post("example.com", work=("x", "y"))      # cached: no new work needed
        self.assertEqual((status, out["cached"]), (200, True))
        self.assertEqual(self.scanned, ["example.com"])

    def test_bots_are_refused(self):
        self.assertEqual(self.post("example.com", headers={"host": "scan.example"})[0], 403)             # no Origin
        self.assertEqual(self.post("example.com", headers={"origin": "https://evil.example", "host": "scan.example"})[0], 403)
        self.assertEqual(self.post("example.com", work=("123.abc.def", "1"))[0], 403)                    # forged puzzle
        challenge, _ = self.solve()
        self.assertEqual(self.post("example.com", work=(challenge, "not-a-solution"))[0], 403)
        work = self.solve()
        self.assertEqual(self.post("a.example.com", work=work)[0], 200)
        self.assertEqual(self.post("b.example.com", work=work)[0], 403)                                  # replayed puzzle
        old = self.api.new_challenge(now=time.time() - 1000)
        self.assertIn("expired", self.api.check_work(old, "0", 0))
        self.assertEqual(self.scanned, ["a.example.com"])

    def test_captcha(self):
        info = self.api.handle("GET", {}, b"", "198.51.100.1")[1]
        self.assertTrue(info["captcha_image"].startswith("data:image/png;base64,iVBOR"))
        self.assertTrue(info["captcha_id"])
        self.assertNotIn("answer", json.dumps(info).lower())
        status, out = self.post("a.example.com", captcha="WRONG")
        self.assertEqual((status, out.get("captcha_failed")), (403, True))
        self.assertEqual(self.post("a.example.com", captcha_id="")[0], 403)
        stale = self.api.captcha.sign(self.api._secret, "ACDEF", now=time.time() - 5000)
        self.assertEqual(self.post("a.example.com", captcha_id=stale)[0], 403)
        forged = self.api.captcha.sign(b"someone-else", "ACDEF")
        self.assertEqual(self.post("a.example.com", captcha_id=forged)[0], 403)
        self.assertEqual(self.scanned, [])
        self.assertEqual(self.post("a.example.com", ip="198.51.100.2")[0], 200)
        # every image decodes to a valid PNG of the advertised size, for every character
        png = self.api.captcha.render(self.api.captcha.ALPHABET[:5])
        self.assertEqual(struct.unpack("!II", png[16:24]), (self.api.captcha.WIDTH, self.api.captcha.HEIGHT))
        for start in range(0, len(self.api.captcha.ALPHABET), 5):
            self.api.captcha.render(self.api.captcha.ALPHABET[start:start + 5])

    def test_policy(self):
        for bad, status in (("ssh://host.example.com", 400), ("example.com:22", 400), ("not a host", 400),
                            ("gopher://x.example", 400)):
            self.assertEqual(self.post(bad)[0], status, bad)
        self.assertEqual(self.api.handle("POST", self.HEADERS, b"{broken", "x")[0], 400)
        self.assertEqual(self.api.handle("DELETE", self.HEADERS, b"", "x")[0], 405)
        self.assertEqual(self.scanned, [])
        # private targets: the real scanner refuses, and the API reports it
        work = self.solve()
        body = json.dumps({"target": "localhost", "challenge": work[0], "nonce": work[1], "captcha": "ACDEF",
                           "captcha_id": self.api.captcha.sign(self.api._secret, "ACDEF")}).encode()
        self.assertEqual(self.api.handle("POST", self.HEADERS, body, "198.51.100.7")[0], 400)

    def test_rate_limit(self):
        codes = [self.post("h%d.example.com" % i, ip="203.0.113.5")[0] for i in range(7)]
        self.assertEqual(codes, [200] * 5 + [429] * 2)
        self.assertEqual(self.post("other.example.com", ip="203.0.113.6")[0], 200)                       # other visitors unaffected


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

    def test_closed_port(self):
        s = socket.create_server(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = Scanner("127.0.0.1", port, timeout=1, allow_private=True).run()
        self.assertEqual(r["status"], "error")
        self.assertIn("TCP connection", r["error"])


if __name__ == "__main__":
    unittest.main()
