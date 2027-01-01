"""IKEv2 (IPsec VPN) probe over UDP.

Only the unauthenticated IKE_SA_INIT exchange is used (RFC 7296). It is
plaintext and shows which key-exchange methods the gateway accepts:

* Post-quantum IKEv2 adds ML-KEM as an *additional* key exchange (transform
  type ADDKE1, RFC 9370) next to a classical one. We offer proposals with and
  without ML-KEM and read which one the gateway selects.
* Classical groups are enumerated cheaply: a proposal naming one group, sent
  with a key share for a different group, draws INVALID_KE_PAYLOAD(group) from
  a gateway that accepts it and NO_PROPOSAL_CHOSEN from one that does not.
* Support for post-quantum preshared keys (PPK, RFC 8784) is announced with a
  USE_PPK notification.

Authentication happens in the encrypted IKE_AUTH exchange and is not visible.
"""

import os
import socket
import struct
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519

ENCR, PRF, INTEG, KE, ADDKE1 = 1, 2, 3, 4, 6

ENCR_NAMES = {3: "3DES", 12: "AES-CBC", 13: "AES-CTR", 14: "AES-CCM-8", 16: "AES-CCM-16", 18: "AES-GCM-8",
              19: "AES-GCM-12", 20: "AES-GCM-16", 23: "CAMELLIA-CBC", 28: "CHACHA20-POLY1305"}
PRF_NAMES = {1: "HMAC-MD5", 2: "HMAC-SHA1", 4: "AES128-XCBC", 5: "HMAC-SHA2-256", 6: "HMAC-SHA2-384",
             7: "HMAC-SHA2-512"}
INTEG_NAMES = {1: "HMAC-MD5-96", 2: "HMAC-SHA1-96", 5: "AES-XCBC-96", 12: "HMAC-SHA2-256-128",
               13: "HMAC-SHA2-384-192", 14: "HMAC-SHA2-512-256"}
KE_NAMES = {1: "modp768", 2: "modp1024", 5: "modp1536", 14: "modp2048", 15: "modp3072", 16: "modp4096",
            17: "modp6144", 18: "modp8192", 19: "ecp256", 20: "ecp384", 21: "ecp521", 22: "modp1024s160",
            23: "modp2048s224", 24: "modp2048s256", 28: "brainpoolP256r1",
            29: "brainpoolP384r1", 30: "brainpoolP512r1", 31: "curve25519", 32: "curve448",
            35: "ml-kem-512", 36: "ml-kem-768", 37: "ml-kem-1024"}
NAMES = {ENCR: ENCR_NAMES, PRF: PRF_NAMES, INTEG: INTEG_NAMES, KE: KE_NAMES, ADDKE1: KE_NAMES}
MLKEM = (36, 37, 35)
WEAK_GROUPS = (1, 2, 5, 22, 23, 24)   # RFC 8247 section 2.4: MUST NOT or SHOULD NOT
_MODP_BYTES = {1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 22: 128, 23: 256, 24: 256}
_CURVES = {19: ec.SECP256R1, 20: ec.SECP384R1, 21: ec.SECP521R1}
# Classical groups probed, strongest/most common first.
CLASSICAL_GROUPS = [31, 19, 20, 21, 32, 14, 15, 16, 24, 23, 5, 2, 22, 1]

N_NO_PROPOSAL, N_INVALID_KE, N_COOKIE = 14, 17, 16390
N_FRAGMENTATION, N_SIG_HASHES, N_USE_PPK, N_INTERMEDIATE = 16430, 16431, 16435, 16438
ERROR_NAMES = {1: "UNSUPPORTED_CRITICAL_PAYLOAD", 4: "INVALID_IKE_SPI", 5: "INVALID_MAJOR_VERSION",
               7: "INVALID_SYNTAX", 14: "NO_PROPOSAL_CHOSEN", 17: "INVALID_KE_PAYLOAD",
               24: "AUTHENTICATION_FAILED"}
HASH_NAMES = {1: "SHA1", 2: "SHA2-256", 3: "SHA2-384", 4: "SHA2-512", 5: "Identity (EdDSA)"}
VENDOR_IDS = {"882fe56d6fd20dbc2251613b2ebe5beb": "strongSwan"}

P_SA, P_KE, P_NONCE, P_NOTIFY, P_VENDOR, P_CERTREQ = 33, 34, 40, 41, 43, 38

AEAD = [(20, 256), (20, 128), (28, None), (19, 256), (16, 256)]
CBC = [(12, 256), (12, 128), (13, 256), (23, 256)]
PRFS = [7, 6, 5, 2]
INTEGS = [14, 13, 12, 2]


def key_share(group):
    """A syntactically valid public value for `group`."""
    if group == 31:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if group == 32:
        return x448.X448PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if group in _CURVES:
        point = ec.generate_private_key(_CURVES[group]()).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        return point[1:]  # IKE uses bare x||y
    if group in _MODP_BYTES:
        return b"\x3f" + os.urandom(_MODP_BYTES[group] - 1)  # below the prime, far from 0/1
    raise ValueError("no key share for group %d" % group)


def _transform(ttype, tid, keylen=None, last=False):
    attrs = struct.pack("!HH", 0x800E, keylen) if keylen else b""
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def build_proposal(number, encr, groups, addke=(), integ=True, last=False):
    items = [(ENCR, tid, keylen) for tid, keylen in encr]
    items += [(PRF, tid, None) for tid in PRFS]
    if integ:
        items += [(INTEG, tid, None) for tid in INTEGS]
    items += [(KE, tid, None) for tid in groups]
    items += [(ADDKE1, tid, None) for tid in addke]
    body = b"".join(_transform(t, i, k, last=(n == len(items) - 1)) for n, (t, i, k) in enumerate(items))
    return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(body), number, 1, 0, len(items)) + body


def proposals(groups, addke=(), encr_aead=AEAD, encr_cbc=CBC):
    """AEAD and non-AEAD ciphers cannot share a proposal (RFC 7296 3.3)."""
    out = []
    if encr_aead:
        out.append((encr_aead, False))
    if encr_cbc:
        out.append((encr_cbc, True))
    return [dict(encr=e, groups=groups, addke=addke, integ=i) for e, i in out]


def _payload(next_type, body):
    return struct.pack("!BBH", next_type, 0, 4 + len(body)) + body


def build_sa_init(spi, nonce, props, ke_group, ke_data, cookie=None):
    sa = b"".join(build_proposal(n + 1, last=(n == len(props) - 1), **p) for n, p in enumerate(props))
    chain = []
    if cookie is not None:
        chain.append((P_NOTIFY, struct.pack("!BBH", 0, 0, N_COOKIE) + cookie))
    chain += [
        (P_SA, sa),
        (P_KE, struct.pack("!HH", ke_group, 0) + ke_data),
        (P_NONCE, nonce),
        (P_NOTIFY, struct.pack("!BBH", 0, 0, N_FRAGMENTATION)),
        (P_NOTIFY, struct.pack("!BBH", 0, 0, N_INTERMEDIATE)),
        (P_NOTIFY, struct.pack("!BBH", 0, 0, N_USE_PPK)),
    ]
    body = b""
    for index, (ptype, data) in enumerate(chain):
        nxt = chain[index + 1][0] if index + 1 < len(chain) else 0
        body += _payload(nxt, data)
    header = spi + bytes(8) + struct.pack("!BBBBII", chain[0][0], 0x20, 34, 0x08, 0, 28 + len(body))
    return header + body


def parse_response(data, spi):
    """Decode an IKE_SA_INIT response into a dict. Raises ValueError if it is not one."""
    if len(data) < 28 or data[:8] != spi:
        raise ValueError("not a reply to our request")
    next_type, version, exchange, flags, _msgid, length = struct.unpack("!BBBBII", data[16:28])
    out = {"major": version >> 4, "transforms": {}, "notifies": {}, "vendor_ids": [], "certreq": False,
           "has_sa": False, "error": None}
    if out["major"] != 2:
        return out
    if exchange != 34 or not flags & 0x20:
        raise ValueError("unexpected IKE exchange %d" % exchange)
    pos, end = 28, min(len(data), length)
    while next_type and pos + 4 <= end:
        following, _crit, plen = struct.unpack("!BBH", data[pos:pos + 4])
        if plen < 4 or pos + plen > end:
            raise ValueError("truncated payload")
        body = data[pos + 4:pos + plen]
        if next_type == P_SA:
            out["has_sa"] = True
            _parse_sa(body, out["transforms"])
        elif next_type == P_NOTIFY and len(body) >= 4:
            spi_size, ntype = body[1], struct.unpack("!H", body[2:4])[0]
            out["notifies"][ntype] = body[4 + spi_size:]
            if ntype < 16384 and out["error"] is None:
                out["error"] = ntype
        elif next_type == P_VENDOR:
            out["vendor_ids"].append(body)
        elif next_type == P_CERTREQ:
            out["certreq"] = True
        next_type, pos = following, pos + plen
    return out


def _parse_sa(body, transforms):
    # A response carries exactly one proposal: the one the gateway selected.
    if len(body) < 8:
        return
    count, pos = body[7], 8 + body[6]
    for _ in range(count):
        if pos + 8 > len(body):
            return
        _last, _r, tlen, ttype, _r2, tid = struct.unpack("!BBHBBH", body[pos:pos + 8])
        keylen = None
        if tlen >= 12 and struct.unpack("!H", body[pos + 8:pos + 10])[0] == 0x800E:
            keylen = struct.unpack("!H", body[pos + 10:pos + 12])[0]
        transforms[ttype] = (tid, keylen)
        pos += max(tlen, 8)


def transform_name(ttype, tid, keylen=None):
    name = NAMES.get(ttype, {}).get(tid, "id %d" % tid)
    return "%s-%d" % (name, keylen) if keylen else name


class Prober:
    def __init__(self, address, port=500, timeout=3.0, retries=2):
        self.address, self.port, self.timeout, self.retries = address, port, timeout, retries
        self.marker = bytes(4) if port == 4500 else b""  # non-ESP marker on the NAT-T port
        self.packets = 0

    def exchange(self, props, ke_group, ke_data=None, follow=True):
        """One IKE_SA_INIT round trip; follows COOKIE and (optionally) one INVALID_KE_PAYLOAD."""
        ke_data = ke_data if ke_data is not None else key_share(ke_group)
        # A busy gateway asks for its cookie back before it does any work. That only counts when the
        # request is otherwise unchanged (RFC 7296 section 2.6), so keep the SPI and the nonce.
        spi, nonce, cookie = os.urandom(8), os.urandom(32), None
        for _ in range(4):
            reply = self._send(build_sa_init(spi, nonce, props, ke_group, ke_data, cookie), spi)
            if reply is None or reply["major"] != 2:
                return reply
            if reply["notifies"].get(N_COOKIE, cookie) != cookie:
                cookie = reply["notifies"][N_COOKIE]
                continue
            wanted = reply["notifies"].get(N_INVALID_KE)
            if follow and wanted and len(wanted) >= 2:
                group = struct.unpack("!H", wanted[:2])[0]
                if group != ke_group and (group in _MODP_BYTES or group in _CURVES or group in (31, 32)):
                    ke_group, ke_data, follow = group, key_share(group), False
                    continue
            return reply
        return reply

    def _send(self, packet, spi):
        family = socket.AF_INET6 if ":" in self.address else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect((self.address, self.port))
            for _ in range(self.retries + 1):
                self.packets += 1
                try:
                    sock.send(self.marker + packet)
                    end = time.monotonic() + self.timeout
                    while True:
                        left = end - time.monotonic()
                        if left <= 0:
                            raise socket.timeout("only stray datagrams")
                        sock.settimeout(left)
                        data = sock.recv(8192)
                        if self.marker and data[:4] == self.marker:
                            data = data[4:]
                        try:
                            return parse_response(data, spi)
                        except (ValueError, struct.error, IndexError):
                            continue  # stray datagram; keep waiting
                except socket.timeout:
                    continue
                except OSError as exc:  # ICMP port unreachable and the like
                    raise ConnectionError(str(exc) or type(exc).__name__)
        return None


def _describe(reply):
    t = reply["transforms"]
    names = {k: transform_name(k, *t[k]) for k in t}
    return {
        "encryption": names.get(ENCR), "encryption_bits": (t.get(ENCR) or (0, None))[1] or (
            256 if t.get(ENCR, (0,))[0] == 28 else 112 if t.get(ENCR, (0,))[0] == 3 else None),
        "prf": names.get(PRF), "integrity": names.get(INTEG) or ("built into AEAD" if ENCR in t else None),
        "group": names.get(KE), "additional_key_exchange": names.get(ADDKE1),
    }


def probe(address, port=500, timeout=3.0):
    """Run the full probe sequence. Returns a JSON-friendly dict; raises
    ConnectionError when nothing answers."""
    prober = Prober(address, port, timeout)
    broad = proposals(CLASSICAL_GROUPS, MLKEM) + proposals(CLASSICAL_GROUPS)
    main = prober.exchange(broad, 31)
    if main is None:
        raise ConnectionError("no IKEv2 answer on UDP %d (filtered, not an IPsec gateway, or it only "
                              "answers known peers)" % port)
    info = {"ike_version": "IKEv%d" % main["major"], "negotiated": None, "groups": [], "mlkem": [],
            "ppk": False, "intermediate": False, "fragmentation": False, "cert_auth_requested": False,
            "signature_hashes": [], "vendor_ids": [], "accepts_3des": False, "rejection": None}
    if main["major"] != 2:
        info["packets"] = prober.packets
        return info

    info["ppk"] = N_USE_PPK in main["notifies"]
    info["intermediate"] = N_INTERMEDIATE in main["notifies"]
    info["fragmentation"] = N_FRAGMENTATION in main["notifies"]
    info["cert_auth_requested"] = main["certreq"]
    hashes = main["notifies"].get(N_SIG_HASHES, b"")
    info["signature_hashes"] = [HASH_NAMES.get(h, "id %d" % h)
                                for (h,) in struct.iter_unpack("!H", hashes[:len(hashes) // 2 * 2])]
    for vid in main["vendor_ids"]:
        label = VENDOR_IDS.get(vid.hex())
        if not label:
            text = vid.decode("ascii", "replace")
            label = text if text.isprintable() and "�" not in text else vid.hex()
        info["vendor_ids"].append(label[:60])

    chosen_group = 31
    if main["has_sa"]:
        info["negotiated"] = _describe(main)
        chosen_group = main["transforms"].get(KE, (31,))[0]
    elif main["error"] is not None:
        info["rejection"] = ERROR_NAMES.get(main["error"], "error %d" % main["error"])

    # Classical groups: mismatched key share -> INVALID_KE_PAYLOAD(group) means "accepted".
    weak_ciphers = AEAD + CBC + [(3, None)]
    for group in CLASSICAL_GROUPS:
        decoy = 19 if group == 31 else 31
        props = proposals([group], encr_cbc=CBC + [(3, None)])
        reply = prober.exchange(props, decoy, follow=False)
        ok = False
        if reply and reply["major"] == 2:
            wanted = reply["notifies"].get(N_INVALID_KE, b"")
            ok = (len(wanted) >= 2 and struct.unpack("!H", wanted[:2])[0] == group) or \
                 reply["transforms"].get(KE, (None,))[0] == group
        info["groups"].append({"id": group, "name": KE_NAMES[group], "supported": ok,
                               "weak": group in WEAK_GROUPS})
    supported = [g["id"] for g in info["groups"] if g["supported"]]
    if supported and not main["has_sa"]:
        chosen_group = supported[0]

    # ML-KEM as an additional key exchange: needs a complete reply naming the ADDKE1 transform.
    if supported or main["has_sa"]:
        for kem in MLKEM:
            # Every complete reply leaves a half-open connection behind, and strongSwan ignores an
            # address that has five, so do not ask for what the first exchange has already shown.
            if main["transforms"].get(ADDKE1, (None,))[0] == kem:
                info["mlkem"].append({"id": kem, "name": KE_NAMES[kem], "supported": True})
                continue
            reply = prober.exchange(proposals(supported or [chosen_group], [kem], encr_cbc=weak_ciphers[5:]),
                                    chosen_group)
            ok = bool(reply and reply["major"] == 2 and reply["transforms"].get(ADDKE1, (None,))[0] == kem)
            info["mlkem"].append({"id": kem, "name": KE_NAMES[kem], "supported": ok})
        reply = prober.exchange(proposals(supported or [chosen_group], encr_aead=None, encr_cbc=[(3, None)]),
                                chosen_group)
        info["accepts_3des"] = bool(reply and reply["major"] == 2 and reply["transforms"].get(ENCR, (None,))[0] == 3)
        if info["negotiated"] is None and reply and reply.get("has_sa"):
            info["negotiated"] = _describe(reply)
    info["packets"] = prober.packets
    return info
