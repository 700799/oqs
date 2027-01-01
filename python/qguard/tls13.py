"""A real (but deliberately unfinished) TLS 1.3 handshake with a post-quantum group.

The group probes in tlsprobe.py only show that a server *names* an ML-KEM
group. Here the scanner goes one step further: it generates an ML-KEM key pair,
sends it, decapsulates the server's ciphertext, derives the handshake traffic
key (RFC 8446 section 7.1) and decrypts the server's flight. That only works if
both sides computed the same shared secret, so it proves the lattice key
exchange really works. We hang up without sending Finished.

With modern=True the ClientHello is the one current browsers send (checked
against Chromium 158): the same groups in the same order, key shares for
X25519MLKEM768 and X25519, and TLS 1.2 as the fallback.

Groups follow RFC 10024 and draft-ietf-tls-mlkem. ML-KEM comes from the
`cryptography` package; with a version that lacks it, SUPPORTED is empty.
"""

import hashlib
import hmac
import os
import socket
import struct
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from . import registry
from .tlsprobe import SCT, ProbeResult, Timed, _ext, _is_ip, _parse_server_hello, _recv_exact, _vec

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:      # older cryptography
    mlkem = None

_SUITES = {0x1301: (hashlib.sha256, 16, AESGCM), 0x1302: (hashlib.sha384, 32, AESGCM),
           0x1303: (hashlib.sha256, 32, ChaCha20Poly1305)}
_CT_SIZE = {768: 1088, 1024: 1568}
# group -> (ML-KEM level, classical partner or None, ML-KEM part first?)
_GROUPS = {
    0x11EC: (768, "x25519", True),       # X25519MLKEM768
    0x11EB: (768, "p256", False),        # SecP256r1MLKEM768
    0x11ED: (1024, "p384", False),       # SecP384r1MLKEM1024
    0x0201: (768, None, True), 0x0202: (1024, None, True),
}
SUPPORTED = frozenset(_GROUPS) if mlkem else frozenset()
CLASSICAL = {0x001D: "x25519", 0x0017: "p256", 0x0018: "p384"}

# What a current browser offers: groups, the ones it sends key shares for, signatures, and TLS 1.2 suites.
MODERN_GROUPS = [0x11EC, 0x001D, 0x0017, 0x0018]
_MODERN_SHARES = [0x11EC, 0x001D]
_MODERN_SIGNATURES = [0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
_MODERN_TLS12 = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
_SEGMENT = 1200      # bytes in the first of two writes: less than any usual packet


class HandshakeError(ValueError):
    """`alert`: the alert the server sent. `group`: the group code it had already agreed to."""

    def __init__(self, message, alert=None, group=None):
        super().__init__(message)
        self.alert, self.group = alert, group


class Classical:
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


class _ClassicalShare(Classical):
    def __init__(self, group):
        super().__init__(CLASSICAL[group])

    def dh_part(self, share):
        return share


class _HybridShare:
    """The bytes to send for `group`, and derive(server share) -> shared secret."""

    def __init__(self, group):
        self.level, partner, self.kem_first = _GROUPS[group]
        cls = mlkem.MLKEM768PrivateKey if self.level == 768 else mlkem.MLKEM1024PrivateKey
        self.kem = cls.generate()
        kem_public = self.kem.public_key().public_bytes_raw()
        self.classical = Classical(partner) if partner else None
        if not self.classical:
            self.public = kem_public
        else:
            self.public = kem_public + self.classical.public if self.kem_first else self.classical.public + kem_public

    def dh_part(self, share):
        """The Diffie-Hellman part of the server's share, or None."""
        if not self.classical:
            return None
        return share[_CT_SIZE[self.level]:] if self.kem_first else share[:self.classical.size]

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


def _u16s(values):
    return b"".join(struct.pack("!H", v) for v in values)


def _client_hello(host, groups, shares, modern, alpn):
    exts = b""
    if host and not _is_ip(host):
        name = host.encode("ascii")
        exts += _ext(0, _vec(b"\x00" + _vec(name, 2), 2))
    exts += _ext(10, _vec(_u16s(groups), 2))
    if modern:
        exts += _ext(11, _vec(b"\x00", 1)) + _ext(23, b"") + _ext(0xFF01, b"\x00")
    exts += _ext(13, _vec(_u16s(_MODERN_SIGNATURES if modern else registry.SIG_SCHEMES), 2))
    if alpn:
        exts += _ext(16, _vec(b"".join(_vec(p.encode(), 1) for p in alpn), 2))
    exts += _ext(SCT, b"")
    exts += _ext(43, _vec(_u16s([0x0304, 0x0303] if modern else [0x0304]), 1))
    exts += _ext(45, _vec(b"\x01", 1))
    exts += _ext(51, _vec(b"".join(struct.pack("!H", g) + _vec(shares[g].public, 2) for g in groups if g in shares), 2))
    suites = [0x1302, 0x1301, 0x1303] + (_MODERN_TLS12 if modern else [])
    body = (struct.pack("!H", 0x0303) + os.urandom(32) + _vec(os.urandom(32), 1)
            + _vec(_u16s(suites), 2) + _vec(b"\x00", 1) + _vec(exts, 2))
    return b"\x01" + _vec(body, 3)       # handshake message, no record header


def _expand_label(hash_fn, secret, label, context, length):
    info = struct.pack("!H", length) + _vec(b"tls13 " + label, 1) + _vec(context, 1) + b"\x01"
    return hmac.new(secret, info, hash_fn).digest()[:length]


def _record(sock):
    head = _recv_exact(sock, 5)
    return head, _recv_exact(sock, struct.unpack("!H", head[3:5])[0])


def _alert(payload):
    code = payload[1] if len(payload) > 1 else 0
    name = str(registry.ALERTS.get(code, code))
    return HandshakeError("alert: %s" % name, alert=name)


def handshake(address, port, host, groups=(0x001D, 0x0017), timeout=8.0, prelude=None,
              modern=False, small=False, split=False, alpn=("h2", "http/1.1")):
    """Complete the key exchange with one of `groups` and decrypt the server's flight.

    modern: send a browser's ClientHello instead. The server may then also answer
    with TLS 1.2 or ask for another group; both are returned as they are, with no
    certificates. small: leave out the ML-KEM key share. split: send the hello in
    two pieces, as happens on real networks because it does not fit one packet.

    Returns {"version", "group", "group_code", "cipher", "alpn", "signature",
    "server_public", "certs" (DER list), "sct"}. Raises OSError, EOFError or ValueError
    (HandshakeError when the server's answer is the reason)."""
    if modern:
        groups = MODERN_GROUPS
    elif isinstance(groups, int):
        groups = [groups]
    offered = [0x001D] if modern and small else _MODERN_SHARES if modern else groups
    if any(g not in SUPPORTED and g not in CLASSICAL for g in offered):
        raise ValueError("no ML-KEM implementation available for this group")
    shares = {g: _ClassicalShare(g) if g in CLASSICAL else _HybridShare(g) for g in offered}
    hello = _client_hello(host, groups, shares, modern, alpn)
    record = b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello
    with socket.create_connection((address, port), timeout=timeout) as sock:
        sock = Timed(sock, timeout)
        if prelude:
            prelude(sock)
        if split:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(record[:_SEGMENT])
            time.sleep(0.04)
            sock.sendall(record[_SEGMENT:])
        else:
            sock.sendall(record)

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
        res = ProbeResult()
        _parse_server_hello(server_hello[4:], res)
        out = {"version": "TLSv1.3", "group": None if res.group is None else registry.group_name(res.group),
               "group_code": res.group, "cipher": registry.cipher_name(res.cipher), "alpn": None, "signature": None,
               "server_public": None, "certs": [], "sct": False}
        if res.version != 0x0304:
            if modern:
                return dict(out, version=registry.VERSIONS.get(res.version, "unknown"))
            raise ValueError("server did not negotiate TLS 1.3")
        if res.hrr:
            if modern:
                return out
            raise ValueError("server wants key exchange group %s" % registry.group_name(res.group))
        if res.cipher not in _SUITES or res.group not in shares:
            raise ValueError("server chose an unsupported cipher or group")
        if res.key_share is None:
            raise ValueError("ServerHello without key_share")
        share, cipher = shares[res.group], res.cipher
        out["server_public"] = share.dh_part(res.key_share)

        # --- key schedule ---
        hash_fn, key_len, aead_cls = _SUITES[cipher]
        size = hash_fn().digest_size
        try:
            shared = share.derive(res.key_share)
        except Exception as exc:
            raise HandshakeError("unusable key share from the server: %s" % (exc or type(exc).__name__), group=res.group)
        early = hmac.new(bytes(size), bytes(size), hash_fn).digest()
        derived = _expand_label(hash_fn, early, b"derived", hash_fn(b"").digest(), size)
        handshake_secret = hmac.new(derived, shared, hash_fn).digest()
        transcript = hash_fn(hello + server_hello).digest()
        server_secret = _expand_label(hash_fn, handshake_secret, b"s hs traffic", transcript, size)
        aead = aead_cls(_expand_label(hash_fn, server_secret, b"key", b"", key_len))
        iv = _expand_label(hash_fn, server_secret, b"iv", b"", 12)

        # --- encrypted flight ---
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
                raise HandshakeError("could not decrypt the server's reply: the shared secrets differ", group=res.group)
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
                        end = p + 2 + struct.unpack("!H", msg[p:p + 2])[0]
                        p += 2
                        while p + 4 <= end:
                            ext_type, n = struct.unpack("!HH", msg[p:p + 4])
                            out["sct"] = out["sct"] or (ext_type == SCT and n > 2)
                            p += 4 + n
                        p = end
                elif mtype == 15:                    # CertificateVerify: last thing we need
                    scheme = struct.unpack("!H", msg[:2])[0]
                    out["signature"] = registry.SIG_SCHEMES.get(scheme, "0x%04X" % scheme)
                    return out
                elif mtype == 20:                    # Finished without a certificate
                    return out
        return out
