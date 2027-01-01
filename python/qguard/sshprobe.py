"""SSH probe: read the banner and the server's KEXINIT, then, when the server
offers an ML-KEM hybrid, complete that key exchange on the same connection.

SSH servers announce every algorithm they accept in plaintext before any key
exchange happens (RFC 4253 section 7.1), so a single read is a full inventory.
The exchange proves the announcement: the server signs a hash that covers the
shared secret, so a valid signature means both sides computed the same one. We
hang up before logging in; no user name or password is ever sent.
"""

import base64
import hashlib
import os
import re
import socket
import struct

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from . import sshratings
from .tls13 import Classical, mlkem
from .tlsprobe import Timed

# OpenSSH 10 client preference order: the first entry the server also lists wins.
CLIENT_KEX_ORDER = [
    "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256", "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
]

KEX_NOTES = {
    "mlkem768x25519-sha256": "X25519 + ML-KEM-768; OpenSSH 10 default",
    "mlkem768nistp256-sha256": "P-256 + ML-KEM-768",
    "mlkem1024nistp384-sha384": "P-384 + ML-KEM-1024",
    "sntrup761x25519-sha512": "X25519 + Streamlined NTRU Prime; OpenSSH 9.0-9.9 default",
    "sntrup761x25519-sha512@openssh.com": "X25519 + Streamlined NTRU Prime (older name)",
    "sntrup4591761x25519-sha512@tinyssh.org": "X25519 + an early NTRU Prime version, since withdrawn",
}
_STRICT_KEX = ("kex-strict-s-v00@openssh.com", "kex-strict-s")
_PQ_TOKENS = ("mlkem", "sntrup", "kyber", "frodo", "ntruprime", "bike", "hqc")
_PQ_SIG_TOKENS = ("mldsa", "ml-dsa", "dilithium", "falcon", "sphincs", "slh-dsa", "slhdsa", "mayo")


def classify_kex(name):
    low = name.lower()
    if any(t in low for t in _PQ_TOKENS):
        hybrid = any(t in low for t in ("x25519", "nistp", "ecdh", "p256", "p384", "p521"))
        return "pq-hybrid" if hybrid else "pq"
    return "classical"


def _rating(kind, name):
    """ssh-audit's rating as a word or two, or "". Vendors append @domain; Kerberos methods (gss-...) a hash."""
    table = sshratings.WEAK[kind]
    for candidate in (name, name.lower(), name.lower().partition("@")[0], name.rpartition("-")[0] + "-*"):
        if candidate in table:
            return table[candidate]
    return ""


def kex_weak(name):
    low = name.lower()
    if low.endswith("-sha1"):
        fallback = "SHA-1" + (" and 1024-bit DH" if "group1-" in low else "")
    else:
        fallback = "small curve" if low.endswith(("nistp192", "nistp224")) else ""
    return _rating("kex", name) or fallback


def classify_hostkey(name):
    return "pq" if any(t in name.lower() for t in _PQ_SIG_TOKENS) else "classical"


def hostkey_weak(name):
    return _rating("key", name)


def cipher_info(name):
    low = name.lower()
    if "arcfour" in low or "rc4" in low:
        weak = "RC4"
    elif "3des" in low:
        weak = "3DES"
    else:
        weak = _rating("enc", name) or ("CBC mode" if low.partition("@")[0].endswith("-cbc") else "")
    bits = 256 if ("256" in low or "chacha20" in low) else 192 if "192" in low else 128 if "128" in low else 0
    bits = {"3DES": 112, "DES": 56}.get(weak) or bits or (128 if weak in ("RC4", "Blowfish", "IDEA") else 0)
    return {"name": name, "key_bits": bits, "quantum_bits": bits // 2, "weak": weak}


def mac_weak(name):
    return _rating("mac", name) or ("MD5" if "md5" in name.lower() else "")


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed by peer")
        buf += chunk
    return buf


def read_banner(sock):
    """Servers may send free-text lines before the 'SSH-' identification."""
    for _ in range(20):
        line = b""
        while not line.endswith(b"\n"):
            chunk = sock.recv(1)
            if not chunk:
                raise EOFError("connection closed before SSH banner")
            line += chunk
            if len(line) > 512:
                raise ValueError("not SSH (oversized banner)")
        text = line.decode("latin-1").rstrip("\r\n")
        if text.startswith("SSH-"):
            return text                    # as sent: trailing blanks are part of what the server signs
    raise ValueError("not SSH (no identification string)")


def parse_kexinit(payload):
    if not payload or payload[0] != 20:
        raise ValueError("expected SSH_MSG_KEXINIT, got message %d" % (payload[0] if payload else -1))
    pos, lists = 17, []
    for _ in range(10):
        (n,) = struct.unpack("!I", payload[pos:pos + 4])
        if n > len(payload):
            raise ValueError("bad name-list length")
        text = payload[pos + 4:pos + 4 + n].decode("ascii", "replace")
        lists.append([x for x in text.split(",") if x])
        pos += 4 + n
    keys = ("kex", "host_keys", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c")
    return dict(zip(keys, lists))


def software(banner):
    """'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13' -> ('2.0', 'OpenSSH_9.6p1 Ubuntu-3ubuntu13')."""
    match = re.match(r"^SSH-([\d.]+)-(.*)$", banner)
    return (match.group(1), match.group(2).strip()) if match else ("?", banner)


# ---- ML-KEM key exchange (draft-ietf-sshm-mlkem-hybrid-kex) ----------------

CLIENT_ID = b"SSH-2.0-qguard_2.0"
# Methods we can complete, and their classical half. ML-KEM-768 comes first in both.
HYBRIDS = {"mlkem768x25519-sha256": "x25519", "mlkem768nistp256-sha256": "p256"}
# Host key signatures we can check, preferred first.
CHECKABLE = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "rsa-sha2-512", "rsa-sha2-256")
_CIPHERS = b"aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr,chacha20-poly1305@openssh.com"
_MACS = b"hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"
_CT_SIZE = 1088


def _string(data):
    return struct.pack("!I", len(data)) + data


def _packet(payload):
    pad = 4 + (8 - (len(payload) + 9) % 8) % 8
    return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)


def _read_packet(sock):
    length, pad = struct.unpack("!IB", _recv_exact(sock, 5))
    if not 2 <= length <= 65536:
        raise ValueError("bad SSH packet length")
    return _recv_exact(sock, length - 1)[:length - 1 - pad]


def _fields(data, count):
    out, pos = [], 0
    for _ in range(count):
        (n,) = struct.unpack("!I", data[pos:pos + 4])
        if pos + 4 + n > len(data):
            raise ValueError("truncated SSH message")
        out.append(data[pos + 4:pos + 4 + n])
        pos += 4 + n
    return out


def _check_host_key(blob, signature, digest):
    """Returns (type, bits, valid) for a host key blob and its signature over `digest`."""
    kind = _fields(blob, 1)[0].decode("ascii", "replace")
    scheme, raw = _fields(signature, 2)
    key = serialization.load_ssh_public_key(kind.encode() + b" " + base64.b64encode(blob))
    bits = getattr(key, "key_size", 256)
    try:
        if kind == "ssh-ed25519":
            key.verify(raw, digest)
        elif kind == "ssh-rsa":
            key.verify(raw, digest, padding.PKCS1v15(), hashes.SHA512() if scheme == b"rsa-sha2-512" else hashes.SHA256())
        else:
            r, s = (int.from_bytes(n, "big") for n in _fields(raw, 2))
            hash_fn = {256: hashes.SHA256, 384: hashes.SHA384, 521: hashes.SHA512}[bits]()
            key.verify(encode_dss_signature(r, s), digest, ec.ECDSA(hash_fn))
    except InvalidSignature:
        return kind, bits, False
    return kind, bits, True


def _complete_kex(sock, method, host_key_algorithm, banner, server_init):
    """Finish the key exchange on `sock`, after both identification strings and the server's KEXINIT."""
    lists = [method.encode(), host_key_algorithm.encode(), _CIPHERS, _CIPHERS, _MACS, _MACS,
             b"none,zlib@openssh.com", b"none,zlib@openssh.com", b"", b""]
    client_init = b"\x14" + os.urandom(16) + b"".join(map(_string, lists)) + bytes(5)
    sock.sendall(_packet(client_init))
    kem, classical = mlkem.MLKEM768PrivateKey.generate(), Classical(HYBRIDS[method])
    sent = kem.public_key().public_bytes_raw() + classical.public
    sock.sendall(_packet(b"\x1e" + _string(sent)))
    reply = _read_packet(sock)
    while reply[0] in (2, 3, 4):                       # IGNORE, UNIMPLEMENTED, DEBUG
        reply = _read_packet(sock)
    if reply[0] == 1:
        raise ValueError("server disconnected: %s" % _fields(reply[5:], 1)[0].decode("latin-1")[:80])
    if reply[0] != 31:
        raise ValueError("unexpected SSH message %d" % reply[0])
    host_key, received, signature = _fields(reply[1:], 3)
    if len(received) != _CT_SIZE + classical.size:
        raise ValueError("server key share has the wrong length")
    secret = hashlib.sha256(kem.decapsulate(received[:_CT_SIZE]) + classical.derive(received[_CT_SIZE:])).digest()
    transcript = (CLIENT_ID, banner.encode("latin-1"), client_init, server_init, host_key, sent, received, secret)
    return _check_host_key(host_key, signature, hashlib.sha256(b"".join(map(_string, transcript))).digest())


def _try_kex(sock, banner, lists, payload):
    """One attempt at the ML-KEM exchange: a pq_handshake dict, or None when there is nothing to try."""
    method = next((k for k in HYBRIDS if k in lists["kex"]), None)
    host_key = next((k for k in CHECKABLE if k in lists["host_keys"]), None)
    if not method or not mlkem:
        return None
    out = {"method": method, "verified": None, "host_key": None, "host_key_bits": None, "error": None}
    if not host_key:
        return dict(out, error="no host key type this scanner can check")
    try:
        kind, bits, valid = _complete_kex(sock, method, host_key, banner, payload)
    except socket.timeout:
        return dict(out, verified=False, error="timeout")
    except (OSError, EOFError, ValueError, struct.error, UnsupportedAlgorithm) as exc:
        return dict(out, verified=False, error=str(exc) or type(exc).__name__)
    if not valid:
        return dict(out, verified=False, wrong=True,
                    error="the host key signature does not match: the shared secrets differ")
    return dict(out, verified=True, host_key=kind, host_key_bits=bits)


def _visit(address, port, timeout):
    """Read banner and KEXINIT, then try the exchange. Returns (info, lists or None, pq_handshake)."""
    with socket.create_connection((address, port), timeout=timeout) as sock:
        sock = Timed(sock, timeout)
        banner = read_banner(sock)
        version, product = software(banner)
        info = {"banner": banner.strip()[:200], "protocol_version": version, "software": product[:120]}
        if version.startswith("1.") and version != "1.99":
            return info, None, None  # SSH-1 only: no KEXINIT to read
        sock.sendall(CLIENT_ID + b"\r\n")
        payload = _read_packet(sock)
        lists = parse_kexinit(payload)
        return info, lists, _try_kex(sock, banner, lists, payload)


def probe(address, port, timeout=8.0):
    """Returns a JSON-friendly dict of what the server announced, with pq_handshake =
    {"method", "verified", "host_key", "host_key_bits", "error"} when an ML-KEM method
    could be tried. Raises when the server cannot be read at all."""
    info, lists, pq = _visit(address, port, timeout)
    if lists is None:
        return info
    # One lost connection is not a broken server: fail three times (twice for a wrong secret) before saying so.
    wrong = 0
    for _ in range(2):
        wrong += bool(pq and pq.pop("wrong", False))
        if not pq or pq["verified"] is not False or wrong == 2:
            break
        try:
            pq = _visit(address, port, min(timeout, 5.0))[2] or pq
        except (OSError, EOFError, ValueError, struct.error):
            pq = dict(pq, verified=None)
    if pq:
        pq.pop("wrong", None)

    # Either direction can use its own list; a weak entry in one is enough to matter.
    def both(a, b):
        return a + [x for x in b if x not in a]

    kex_names = [k for k in lists["kex"] if k not in sshratings.PSEUDO]
    info["strict_kex"] = any(k in lists["kex"] for k in _STRICT_KEX)
    info["kex"] = [{"name": k, "kind": classify_kex(k), "note": KEX_NOTES.get(k, ""), "weak": kex_weak(k)}
                   for k in kex_names]
    info["host_keys"] = [{"name": k, "kind": classify_hostkey(k), "weak": hostkey_weak(k)} for k in lists["host_keys"]]
    info["ciphers"] = [cipher_info(c) for c in both(lists["enc_s2c"], lists["enc_c2s"])]
    info["macs"] = [{"name": m, "weak": mac_weak(m)} for m in both(lists["mac_s2c"], lists["mac_c2s"])]
    info["compression"] = lists["comp_s2c"]
    info["modern_client_kex"] = next((k for k in CLIENT_KEX_ORDER if k in kex_names), kex_names[0] if kex_names else None)
    info["pq_handshake"] = pq
    return info
