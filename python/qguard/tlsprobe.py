"""Hand-rolled TLS ClientHello prober.

We never complete a handshake here. Everything this module learns comes from
the server's first flight, which is plaintext:

* TLS 1.3: we send an *empty* key_share (RFC 8446 section 4.2.8 allows this
  "to request group selection from the server"). A server that supports one of
  the offered groups answers with a HelloRetryRequest naming the group and
  cipher suite it picked. No key material is needed, so we can probe for
  ML-KEM groups without implementing ML-KEM, and independently of whatever
  OpenSSL the scanner host has.
* TLS <= 1.2: ServerHello, Certificate and ServerKeyExchange are all sent in
  the clear, giving version, cipher suite, chain, and the (EC)DHE parameters.
"""

import ipaddress
import os
import socket
import struct
import time

from . import registry
from .starttls import StartTLSError

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
DOWNGRADE_MARKER = b"DOWNGRD\x01"
SCT = 18      # asks for proof that the certificate is in the public logs (RFC 6962), as browsers do

REC_ALERT, REC_HANDSHAKE = 0x15, 0x16
HS_SERVER_HELLO, HS_CERTIFICATE, HS_SERVER_KEY_EXCHANGE, HS_SERVER_HELLO_DONE = 2, 11, 12, 14


class ProbeResult:
    """Outcome of one ClientHello."""

    def __init__(self):
        self.status = "error"      # hello | alert | error
        self.error = None          # text for status == error
        self.alert = None          # alert name for status == alert
        self.version = None        # negotiated version code
        self.cipher = None         # selected cipher code
        self.hrr = False           # True if the reply was a HelloRetryRequest
        self.group = None          # TLS 1.3 selected group (HRR or key_share)
        self.key_share = None      # TLS 1.3 server key share bytes
        self.marker = False        # True if the random carries the TLS 1.3 downgrade marker
        self.certs = []            # DER certs (TLS <= 1.2 only)
        self.kex_curve = None      # TLS 1.2 ECDHE named curve
        self.kex_public = None     # TLS 1.2 server (EC)DHE public value
        self.dh_bits = None        # TLS 1.2 DHE prime size
        self.kex_sig = None        # TLS 1.2 ServerKeyExchange signature scheme
        self.extensions = []       # extension ids echoed by server
        self.sct = False           # True if the server sent proof that its certificate is publicly logged

    @property
    def ok(self):
        return self.status == "hello"

    def __repr__(self):
        return "<ProbeResult %s v=%s c=%s g=%s alert=%s err=%s>" % (
            self.status, self.version, self.cipher, self.group, self.alert, self.error)


def _vec(data, length_bytes):
    return len(data).to_bytes(length_bytes, "big") + data


def _ext(ext_type, data):
    return struct.pack("!HH", ext_type, len(data)) + data


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_client_hello(host, legacy_version, ciphers, groups=None, tls13=False,
                       extensions=True, alpn=None):
    """Serialise a ClientHello record.

    legacy_version: value for ClientHello.client_version (the max version when
        tls13 is False).
    tls13: add supported_versions=[TLS 1.3] and an empty key_share.
    extensions: False produces a bare SSLv3-style hello.
    """
    body = struct.pack("!H", legacy_version) + os.urandom(32)
    body += _vec(os.urandom(32) if tls13 else b"", 1)
    body += _vec(b"".join(struct.pack("!H", c) for c in ciphers), 2)
    body += _vec(b"\x00", 1)  # null compression

    if extensions:
        exts = b""
        if host and not _is_ip(host):
            name = host.encode("idna")
            exts += _ext(0, _vec(b"\x00" + _vec(name, 2), 2))
        if groups:
            exts += _ext(10, _vec(b"".join(struct.pack("!H", g) for g in groups), 2))
        exts += _ext(11, _vec(b"\x00", 1))                     # ec_point_formats: uncompressed
        exts += _ext(13, _vec(b"".join(struct.pack("!H", s) for s in registry.SIG_SCHEMES), 2))
        if alpn:
            exts += _ext(16, _vec(b"".join(_vec(p.encode(), 1) for p in alpn), 2))
        exts += _ext(SCT, b"")
        if tls13:
            exts += _ext(43, _vec(struct.pack("!H", 0x0304), 1))  # supported_versions
            exts += _ext(45, _vec(b"\x01", 1))                    # psk_key_exchange_modes: psk_dhe_ke
            exts += _ext(51, _vec(b"", 2))                        # key_share: empty -> ask server to choose
        else:
            exts += _ext(23, b"")                                 # extended_master_secret
            exts += _ext(0xFF01, b"\x00")                         # renegotiation_info
        body += _vec(exts, 2)

    handshake = b"\x01" + _vec(body, 3)
    record_version = min(legacy_version, 0x0301) if legacy_version > 0x0300 else 0x0300
    return struct.pack("!BHH", REC_HANDSHAKE, record_version, len(handshake)) + handshake


class Timed:
    """A socket whose reads share one time limit, twice that of a single read.

    Otherwise a server that sends a byte now and then could hold a scan open for ever."""

    def __init__(self, sock, timeout):
        self._sock, self._timeout, self._end = sock, timeout, time.monotonic() + 2 * timeout

    def recv(self, size):
        left = self._end - time.monotonic()
        if left <= 0:
            raise socket.timeout("timed out")
        self._sock.settimeout(min(self._timeout, left))
        return self._sock.recv(size)

    def __getattr__(self, name):
        return getattr(self._sock, name)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed by peer")
        buf += chunk
    return buf


def _parse_server_hello(body, res):
    if len(body) < 38:
        raise ValueError("short ServerHello")
    res.version = struct.unpack("!H", body[:2])[0]
    res.hrr = body[2:34] == HRR_RANDOM
    # A TLS 1.3 server that ends up in TLS 1.2 must say so here (RFC 8446 section 4.1.3).
    res.marker = body[26:34] == DOWNGRADE_MARKER
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    res.cipher = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 3  # cipher + compression
    if pos + 2 > len(body):
        return
    ext_total = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 2
    end = min(len(body), pos + ext_total)
    while pos + 4 <= end:
        etype, elen = struct.unpack("!HH", body[pos:pos + 4])
        data = body[pos + 4:pos + 4 + elen]
        pos += 4 + elen
        res.extensions.append(etype)
        if etype == 43 and len(data) >= 2:
            res.version = struct.unpack("!H", data[:2])[0]
        elif etype == SCT and len(data) > 2:
            res.sct = True
        elif etype == 51 and len(data) >= 2:
            res.group = struct.unpack("!H", data[:2])[0]
            if len(data) > 4:
                res.key_share = data[4:4 + struct.unpack("!H", data[2:4])[0]]


def _parse_certificate(body, res):
    total = int.from_bytes(body[:3], "big")
    pos, end = 3, min(len(body), 3 + total)
    while pos + 3 <= end:
        n = int.from_bytes(body[pos:pos + 3], "big")
        res.certs.append(body[pos + 3:pos + 3 + n])
        pos += 3 + n


def _parse_server_key_exchange(body, res):
    kex = registry.describe_cipher(res.cipher)["kex"] if res.cipher is not None else ""
    try:
        if kex == "ECDHE" and body[0] == 3:  # named_curve
            res.kex_curve = struct.unpack("!H", body[1:3])[0]
            pos = 4 + body[3]
            res.kex_public = body[4:pos]
        elif kex == "DHE":
            plen = struct.unpack("!H", body[:2])[0]
            prime = body[2:2 + plen].lstrip(b"\x00")
            res.dh_bits = len(prime) * 8 - (8 - prime[0].bit_length()) if prime else 0
            pos = 2 + plen
            for _ in range(2):  # g, Ys
                start = pos + 2
                pos = start + struct.unpack("!H", body[pos:start])[0]
            res.kex_public = body[start:pos]
        else:
            return
        if res.version == 0x0303 and pos + 2 <= len(body):
            res.kex_sig = struct.unpack("!H", body[pos:pos + 2])[0]
    except (IndexError, struct.error):
        pass


def read_server_flight(sock, full_flight=False):
    """Read records until we have the ServerHello (or, with full_flight, until
    ServerHelloDone for TLS <= 1.2)."""
    res = ProbeResult()
    stream = b""
    try:
        while True:
            rtype, _rver, rlen = struct.unpack("!BHH", _recv_exact(sock, 5))
            if rlen > 18432:
                raise ValueError("oversized record; not TLS")
            payload = _recv_exact(sock, rlen)
            if rtype == REC_ALERT:
                if res.ok:
                    return res
                res.status = "alert"
                code = payload[1] if len(payload) >= 2 else -1
                res.alert = registry.ALERTS.get(code, "alert_%d" % code)
                return res
            if rtype != REC_HANDSHAKE:
                if res.ok:
                    return res  # e.g. ChangeCipherSpec / encrypted data after a TLS 1.3 ServerHello
                raise ValueError("unexpected record type %d; not TLS" % rtype)
            stream += payload
            while len(stream) >= 4:
                mlen = int.from_bytes(stream[1:4], "big")
                if len(stream) < 4 + mlen:
                    break
                mtype, body = stream[0], stream[4:4 + mlen]
                stream = stream[4 + mlen:]
                if mtype == HS_SERVER_HELLO:
                    _parse_server_hello(body, res)
                    res.status = "hello"
                    if not full_flight or res.version == 0x0304:
                        return res
                elif mtype == HS_CERTIFICATE:
                    _parse_certificate(body, res)
                elif mtype == HS_SERVER_KEY_EXCHANGE:
                    _parse_server_key_exchange(body, res)
                elif mtype == HS_SERVER_HELLO_DONE:
                    return res
    except (EOFError, ConnectionError) as exc:
        if not res.ok:
            res.error = str(exc) or exc.__class__.__name__
    except socket.timeout:
        if not res.ok:
            res.error = "timeout"
    except (ValueError, struct.error, IndexError) as exc:
        if not res.ok:
            res.error = "parse error: %s" % exc
    except OSError as exc:
        if not res.ok:
            res.error = str(exc)
    return res


def probe(address, port, host, hello, timeout=8.0, full_flight=False, retries=1, prelude=None):
    """Open a TCP connection to `address`, send `hello`, parse the reply."""
    res = None
    for _ in range(retries + 1):
        try:
            with socket.create_connection((address, port), timeout=timeout) as sock:
                sock = Timed(sock, timeout)
                if prelude:
                    prelude(sock)
                sock.sendall(hello)
                res = read_server_flight(sock, full_flight=full_flight)
        except socket.timeout:
            res = ProbeResult()
            res.error = "timeout"
        except StartTLSError as exc:
            res = ProbeResult()
            res.error = str(exc)
        except OSError as exc:
            res = ProbeResult()
            res.error = str(exc) or exc.__class__.__name__
        # A reset/EOF is a legitimate "no" from many stacks; only retry timeouts.
        if res.status != "error" or res.error != "timeout":
            break
    return res
