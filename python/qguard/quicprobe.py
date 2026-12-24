"""Which TLS 1.3 group does a server pick over QUIC (HTTP/3)?

Browsers move to HTTP/3 when a site advertises it, and the QUIC endpoint is
often separate software with its own settings, so its answer can differ from
the one over TCP. As in tlsprobe.py we send an empty key_share and read the
group from the HelloRetryRequest. That exchange travels in QUIC Initial packets,
whose keys are derived from the connection ID on the wire (RFC 9001 section
5.2), so no secret is needed to read them. One datagram each way, two when the
server first asks for address validation (Retry).
"""

import hashlib
import hmac
import os
import socket
import struct
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import registry
from .tlsprobe import ProbeResult, _ext, _is_ip, _parse_server_hello, _vec

_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")   # QUIC version 1


def _expand(secret, label, length):
    info = struct.pack("!H", length) + _vec(b"tls13 " + label, 1) + b"\x00\x01"
    return hmac.new(secret, info, hashlib.sha256).digest()[:length]


class InitialKeys:
    """Packet protection for Initial packets; side is "client" or "server"."""

    def __init__(self, dcid, side):
        secret = _expand(hmac.new(_SALT, dcid, hashlib.sha256).digest(), side.encode() + b" in", 32)
        self._hp = Cipher(algorithms.AES(_expand(secret, b"quic hp", 16)), modes.ECB())
        self.aead = AESGCM(_expand(secret, b"quic key", 16))
        self._iv = int.from_bytes(_expand(secret, b"quic iv", 12), "big")

    def mask(self, sample):
        return self._hp.encryptor().update(sample)

    def nonce(self, number):
        return (self._iv ^ number).to_bytes(12, "big")


def _varint(n):
    return bytes([n]) if n < 64 else struct.pack("!H", 0x4000 | n) if n < 16384 else struct.pack("!I", 0x80000000 | n)


class _Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    @property
    def left(self):
        return len(self.data) - self.pos

    def take(self, n):
        if n > self.left:
            raise ValueError("truncated QUIC packet")
        self.pos += n
        return self.data[self.pos - n:self.pos]

    def varint(self):
        first = self.take(1)[0]
        return int.from_bytes(bytes([first & 63]) + self.take((1 << (first >> 6)) - 1), "big")


def _client_hello(host, groups, scid):
    def u16s(values):
        return b"".join(struct.pack("!H", v) for v in values)

    exts = _ext(0, _vec(b"\x00" + _vec(host.encode("idna"), 2), 2)) if host and not _is_ip(host) else b""
    exts += _ext(10, _vec(u16s(groups), 2)) + _ext(13, _vec(u16s(registry.SIG_SCHEMES), 2))
    exts += _ext(16, _vec(_vec(b"h3", 1), 2)) + _ext(43, _vec(u16s([0x0304]), 1)) + _ext(45, _vec(b"\x01", 1))
    exts += _ext(51, _vec(b"", 2))                                                  # empty key_share: server chooses
    exts += _ext(57, b"\x0f" + _vec(scid, 1) + b"\x04\x04" + struct.pack("!I", 0x80100000))   # transport parameters
    suites = u16s(list(registry.TLS13_CIPHERS)[:3])
    body = struct.pack("!H", 0x0303) + os.urandom(32) + b"\x00" + _vec(suites, 2) + _vec(b"\x00", 1) + _vec(exts, 2)
    return b"\x01" + _vec(body, 3)


def initial_packet(hello, dcid, scid, token=b"", number=0):
    """Wrap a ClientHello in one protected, padded Initial packet."""
    frame = b"\x06\x00" + _varint(len(hello)) + hello                               # CRYPTO at offset 0
    start = b"\xc3" + struct.pack("!I", 1) + _vec(dcid, 1) + _vec(scid, 1) + _varint(len(token)) + token
    payload = frame + bytes(max(0, 1200 - len(start) - 2 - 4 - 16 - len(frame)))    # PADDING
    head = start + struct.pack("!H", 0x4000 | (4 + len(payload) + 16)) + struct.pack("!I", number)
    keys = InitialKeys(dcid, "client")
    packet = bytearray(head + keys.aead.encrypt(keys.nonce(number), payload, head))
    at = len(head) - 4
    mask = keys.mask(bytes(packet[at + 4:at + 20]))
    packet[0] ^= mask[0] & 0x0F
    for i in range(4):
        packet[at + i] ^= mask[1 + i]
    return bytes(packet)


def read_datagram(data, dcid, chunks):
    """Decode one datagram from the server; CRYPTO data is added to `chunks` ({offset: bytes})."""
    out = {"retry": None, "unsupported": False, "close": None}
    r = _Reader(data)
    while r.left > 20 and data[r.pos] & 0x80:
        start = r.pos
        first = r.take(1)[0]
        version = struct.unpack("!I", r.take(4))[0]
        r.take(r.take(1)[0])
        scid = r.take(r.take(1)[0])
        if version == 0:                                                            # Version Negotiation
            out["unsupported"] = True
            return out
        kind = (first >> 4) & 3
        if kind == 3:
            out["retry"] = (scid, r.take(r.left - 16))
            return out
        if kind == 0:
            r.take(r.varint())
        length = r.varint()
        at = r.pos - start
        r.take(length)
        if kind != 0:                                                               # needs real keys
            continue
        packet, keys = bytearray(data[start:r.pos]), InitialKeys(dcid, "server")
        mask = keys.mask(bytes(packet[at + 4:at + 20]))
        packet[0] ^= mask[0] & 0x0F
        size = (packet[0] & 3) + 1
        for i in range(size):
            packet[at + i] ^= mask[1 + i]
        number = int.from_bytes(packet[at:at + size], "big")
        f = _Reader(keys.aead.decrypt(keys.nonce(number), bytes(packet[at + size:]), bytes(packet[:at + size])))
        while f.left:
            frame = f.take(1)[0]
            if frame <= 1:                                                          # PADDING, PING
                continue
            if frame in (2, 3):                                                     # ACK
                f.varint(), f.varint()
                for _ in range(2 * f.varint() + 1 + (3 if frame == 3 else 0)):
                    f.varint()
            elif frame == 6:
                offset = f.varint()
                chunks[offset] = f.take(f.varint())
            else:
                if frame == 0x1C:
                    out["close"] = f.varint()
                break
    return out


def _answer(got, chunks):
    """(group, error) once the server's reply is complete, else None."""
    if got["unsupported"]:
        return None, "QUIC version 1 is not supported"
    if got["close"] is not None:
        alert = got["close"] - 0x100 if 0x100 <= got["close"] < 0x200 else None
        return None, "QUIC error 0x%x" % got["close"] if alert is None else "alert: %s" % registry.ALERTS.get(alert, alert)
    stream = b"".join(data for _, data in sorted(chunks.items()))
    if len(stream) < 4 or stream[0] != 2 or len(stream) < 4 + int.from_bytes(stream[1:4], "big"):
        return None
    res = ProbeResult()
    _parse_server_hello(stream[4:], res)
    return res.group, "no key exchange group named" if res.group is None else None


def probe(address, port, host, groups, timeout=2.0):
    """Returns (group code or None, error or None)."""
    scid = os.urandom(8)
    hello, dcid, chunks, retried = _client_hello(host, groups, scid), os.urandom(8), {}, False
    try:
        for _ in range(2):
            with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect((address, port))
                sock.send(initial_packet(hello, dcid, scid))
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    sock.settimeout(max(0.01, deadline - time.monotonic()))
                    try:
                        got = read_datagram(sock.recv(65535), dcid, chunks)
                    except socket.timeout:
                        break
                    except (ValueError, IndexError, struct.error, InvalidTag):
                        continue                                                    # stray or damaged datagram
                    if got["retry"] and not retried:
                        retried, chunks = True, {}
                        dcid = got["retry"][0]
                        sock.send(initial_packet(hello, dcid, scid, got["retry"][1], 1))   # answer on the same socket
                        continue
                    answer = _answer(got, chunks)
                    if answer:
                        return answer
    except ConnectionRefusedError:
        return None, "port closed"
    except OSError as exc:
        return None, str(exc)
    return None, "no answer"
