"""A real (but deliberately unfinished) TLS 1.3 handshake with a post-quantum group.

The group probes in tlsprobe.py only show that a server *names* an ML-KEM
group. Here the scanner goes one step further: it generates an ML-KEM key pair,
sends it, decapsulates the server's ciphertext, derives the handshake traffic
key (RFC 8446 section 7.1) and decrypts the server's flight. That only works if
both sides computed the same shared secret, so it proves the lattice key
exchange really works. We hang up without sending Finished.

Groups follow draft-ietf-tls-ecdhe-mlkem and draft-ietf-tls-mlkem. ML-KEM comes
from the `cryptography` package; with a version that lacks it, SUPPORTED is empty.
"""

import hashlib
import hmac
import os
import socket
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import registry
from .tlsprobe import HRR_RANDOM, _ext, _is_ip, _recv_exact, _vec

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:      # older cryptography
    mlkem = None

_SUITES = {0x1301: (hashlib.sha256, 16), 0x1302: (hashlib.sha384, 32)}
_CT_SIZE = {768: 1088, 1024: 1568}
# group -> (ML-KEM level, classical partner or None, ML-KEM part first?)
_GROUPS = {
    0x11EC: (768, "x25519", True),       # X25519MLKEM768
    0x11EB: (768, "p256", False),        # SecP256r1MLKEM768
    0x11ED: (1024, "p384", False),       # SecP384r1MLKEM1024
    0x0201: (768, None, True), 0x0202: (1024, None, True),
}
SUPPORTED = frozenset(_GROUPS) if mlkem else frozenset()


class _Classical:
    SIZES = {"x25519": 32, "p256": 65, "p384": 97}

    def __init__(self, kind):
        self.kind, self.size = kind, self.SIZES[kind]
        if kind == "x25519":
            self.key = x25519.X25519PrivateKey.generate()
            self.public = self.key.public_key().public_bytes_raw()
        else:
            self.curve = ec.SECP256R1() if kind == "p256" else ec.SECP384R1()
            self.key = ec.generate_private_key(self.curve)
            self.public = self.key.public_key().public_bytes(serialization.Encoding.X962,
                                                             serialization.PublicFormat.UncompressedPoint)

    def derive(self, peer):
        if self.kind == "x25519":
            return self.key.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
        return self.key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(self.curve, peer))


class _KeyShare:
    """The bytes to send for `group`, and derive(server share) -> shared secret."""

    def __init__(self, group):
        self.level, partner, self.kem_first = _GROUPS[group]
        cls = mlkem.MLKEM768PrivateKey if self.level == 768 else mlkem.MLKEM1024PrivateKey
        self.kem = cls.generate()
        kem_public = self.kem.public_key().public_bytes_raw()
        self.classical = _Classical(partner) if partner else None
        if not self.classical:
            self.public = kem_public
        else:
            self.public = kem_public + self.classical.public if self.kem_first else self.classical.public + kem_public

    def derive(self, share):
        ct_size = _CT_SIZE[self.level]
        if not self.classical:
            return self.kem.decapsulate(share)
        size = self.classical.size
        if len(share) != ct_size + size:
            raise ValueError("server key share has the wrong length")
        if self.kem_first:
            return self.kem.decapsulate(share[:ct_size]) + self.classical.derive(share[ct_size:])
        return self.classical.derive(share[:size]) + self.kem.decapsulate(share[size:])


def _client_hello(host, group, share):
    exts = b""
    if host and not _is_ip(host):
        name = host.encode("ascii")
        exts += _ext(0, _vec(b"\x00" + _vec(name, 2), 2))
    exts += _ext(10, _vec(struct.pack("!H", group), 2))
    exts += _ext(13, _vec(b"".join(struct.pack("!H", s) for s in registry.SIG_SCHEMES), 2))
    exts += _ext(16, _vec(_vec(b"h2", 1) + _vec(b"http/1.1", 1), 2))
    exts += _ext(43, _vec(struct.pack("!H", 0x0304), 1))
    exts += _ext(45, _vec(b"\x01", 1))
    exts += _ext(51, _vec(struct.pack("!H", group) + _vec(share.public, 2), 2))
    body = (struct.pack("!H", 0x0303) + os.urandom(32) + _vec(os.urandom(32), 1)
            + _vec(struct.pack("!HH", 0x1302, 0x1301), 2) + _vec(b"\x00", 1) + _vec(exts, 2))
    return b"\x01" + _vec(body, 3)       # handshake message, no record header


def _expand_label(hash_fn, secret, label, context, length):
    info = struct.pack("!H", length) + _vec(b"tls13 " + label, 1) + _vec(context, 1) + b"\x01"
    return hmac.new(secret, info, hash_fn).digest()[:length]


def _record(sock):
    head = _recv_exact(sock, 5)
    return head, _recv_exact(sock, struct.unpack("!H", head[3:5])[0])


def _alert(payload):
    code = payload[1] if len(payload) > 1 else 0
    return ValueError("alert: %s" % registry.ALERTS.get(code, code))


def handshake(address, port, host, group, timeout=8.0, prelude=None):
    """Complete the key exchange with `group` and decrypt the server's flight.

    Returns {"group", "cipher", "alpn", "certs" (DER list)}. Raises OSError or
    ValueError when the handshake cannot be completed."""
    if group not in SUPPORTED:
        raise ValueError("no ML-KEM implementation available for this group")
    share = _KeyShare(group)
    hello = _client_hello(host, group, share)
    with socket.create_connection((address, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        if prelude:
            prelude(sock)
        sock.sendall(b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello)

        # --- plaintext ServerHello ---
        plain = b""
        while len(plain) < 4 or len(plain) < 4 + int.from_bytes(plain[1:4], "big"):
            head, payload = _record(sock)
            if head[0] == 0x15:
                raise _alert(payload)
            if head[0] != 0x16:
                raise ValueError("unexpected record before ServerHello")
            plain += payload
        server_hello = plain[:4 + int.from_bytes(plain[1:4], "big")]
        body = server_hello[4:]
        if body[2:34] == HRR_RANDOM:
            raise ValueError("server asked for a different key exchange group")
        pos = 35 + body[34]
        cipher = struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 3
        end = pos + 2 + struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2
        version = chosen = server_share = None
        while pos + 4 <= end:
            ext_type, length = struct.unpack("!HH", body[pos:pos + 4])
            data = body[pos + 4:pos + 4 + length]
            pos += 4 + length
            if ext_type == 43:
                version = struct.unpack("!H", data[:2])[0]
            elif ext_type == 51:
                chosen = struct.unpack("!H", data[:2])[0]
                server_share = data[4:4 + struct.unpack("!H", data[2:4])[0]]
        if version != 0x0304:
            raise ValueError("server did not negotiate TLS 1.3")
        if cipher not in _SUITES or chosen != group or server_share is None:
            raise ValueError("server chose an unsupported cipher or group")

        # --- key schedule ---
        hash_fn, key_len = _SUITES[cipher]
        size = hash_fn().digest_size
        shared = share.derive(server_share)
        early = hmac.new(bytes(size), bytes(size), hash_fn).digest()
        derived = _expand_label(hash_fn, early, b"derived", hash_fn(b"").digest(), size)
        handshake_secret = hmac.new(derived, shared, hash_fn).digest()
        transcript = hash_fn(hello + server_hello).digest()
        server_secret = _expand_label(hash_fn, handshake_secret, b"s hs traffic", transcript, size)
        aead = AESGCM(_expand_label(hash_fn, server_secret, b"key", b"", key_len))
        iv = _expand_label(hash_fn, server_secret, b"iv", b"", 12)

        # --- encrypted flight ---
        out = {"group": registry.group_name(group), "cipher": registry.cipher_name(cipher), "alpn": None, "certs": []}
        pending, seq = b"", 0
        for _ in range(64):
            head, payload = _record(sock)
            if head[0] == 0x14:                      # compatibility ChangeCipherSpec
                continue
            if head[0] != 0x17:
                raise ValueError("unexpected record in encrypted flight")
            nonce = (int.from_bytes(iv, "big") ^ seq).to_bytes(12, "big")
            seq += 1
            try:
                inner = aead.decrypt(nonce, payload, head).rstrip(b"\x00")
            except Exception:
                raise ValueError("could not decrypt the server's reply: the shared secrets differ")
            kind, inner = inner[-1], inner[:-1]
            if kind == 0x15:
                raise _alert(inner)
            if kind != 0x16:
                continue
            pending += inner
            while len(pending) >= 4 and len(pending) >= 4 + int.from_bytes(pending[1:4], "big"):
                length = int.from_bytes(pending[1:4], "big")
                mtype, msg, pending = pending[0], pending[4:4 + length], pending[4 + length:]
                if mtype == 8:                       # EncryptedExtensions
                    p = 2
                    while p + 4 <= len(msg):
                        ext_type, n = struct.unpack("!HH", msg[p:p + 4])
                        if ext_type == 16 and n > 3:
                            out["alpn"] = msg[p + 7:p + 7 + msg[p + 6]].decode("ascii", "replace")
                        p += 4 + n
                elif mtype == 11:                    # Certificate
                    p = 1 + msg[0] + 3
                    while p + 3 <= len(msg):
                        n = int.from_bytes(msg[p:p + 3], "big")
                        out["certs"].append(msg[p + 3:p + 3 + n])
                        p += 3 + n
                        p += 2 + struct.unpack("!H", msg[p:p + 2])[0]
                elif mtype in (15, 20):              # CertificateVerify / Finished
                    return out
        return out
