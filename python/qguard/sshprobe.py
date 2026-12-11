"""SSH probe: one connection, read the banner and the server's KEXINIT.

SSH servers announce every algorithm they accept in plaintext before any key
exchange happens (RFC 4253 section 7.1), so a single read is a full inventory.
"""

import re
import socket
import struct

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
}
_PSEUDO = ("ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com")
_PQ_TOKENS = ("mlkem", "sntrup", "kyber", "frodo", "ntruprime", "bike", "hqc")
_PQ_SIG_TOKENS = ("mldsa", "ml-dsa", "dilithium", "falcon", "sphincs", "slh-dsa", "slhdsa", "mayo")


def classify_kex(name):
    low = name.lower()
    if any(t in low for t in _PQ_TOKENS):
        hybrid = any(t in low for t in ("x25519", "nistp", "ecdh", "p256", "p384", "p521"))
        return "pq-hybrid" if hybrid else "pq"
    return "classical"


def kex_weak(name):
    low = name.lower()
    if low.endswith("-sha1") or low in ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"):
        return "SHA-1" + (" and 1024-bit DH" if "group1-" in low else "")
    return ""


def classify_hostkey(name):
    return "pq" if any(t in name.lower() for t in _PQ_SIG_TOKENS) else "classical"


def hostkey_weak(name):
    low = name.lower()
    if low == "ssh-dss":
        return "DSA"
    if low == "ssh-rsa":
        return "RSA with SHA-1"
    return ""


def cipher_info(name):
    low = name.lower()
    bits = 256 if ("256" in low or "chacha20" in low) else 192 if "192" in low else 128 if "128" in low else 0
    weak = ""
    if low == "none":
        weak = "no encryption"
    elif "arcfour" in low or "rc4" in low:
        weak, bits = "RC4", bits or 128
    elif "3des" in low:
        weak, bits = "3DES", 112
    elif low.startswith(("blowfish", "cast128", "des-")):
        weak, bits = "legacy cipher", bits or 64
    elif low.endswith("-cbc") or low == "rijndael-cbc@lysator.liu.se":
        weak = "CBC mode"
    return {"name": name, "key_bits": bits, "quantum_bits": bits // 2, "weak": weak}


def mac_weak(name):
    low = name.lower()
    if "md5" in low:
        return "MD5"
    if low == "none":
        return "no integrity"
    return ""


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
        text = line.decode("latin-1").strip()
        if text.startswith("SSH-"):
            return text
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


def probe(address, port, timeout=8.0):
    """Returns a JSON-friendly dict of what the server announced. Raises on failure."""
    with socket.create_connection((address, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        banner = read_banner(sock)
        version, product = software(banner)
        info = {"banner": banner[:200], "protocol_version": version, "software": product[:120]}
        if version.startswith("1.") and version != "1.99":
            return info  # SSH-1 only: no KEXINIT to read
        sock.sendall(b"SSH-2.0-qguard_2.0\r\n")
        length, pad = struct.unpack("!IB", _recv_exact(sock, 5))
        if not 2 <= length <= 65536:
            raise ValueError("bad SSH packet length")
        lists = parse_kexinit(_recv_exact(sock, length - 1)[:length - 1 - pad])

    kex_names = [k for k in lists["kex"] if k not in _PSEUDO]
    info["strict_kex"] = "kex-strict-s-v00@openssh.com" in lists["kex"]
    info["kex"] = [{"name": k, "kind": classify_kex(k), "note": KEX_NOTES.get(k, ""), "weak": kex_weak(k)}
                   for k in kex_names]
    info["host_keys"] = [{"name": k, "kind": classify_hostkey(k), "weak": hostkey_weak(k)} for k in lists["host_keys"]]
    info["ciphers"] = [cipher_info(c) for c in lists["enc_s2c"]]
    info["macs"] = [{"name": m, "weak": mac_weak(m)} for m in lists["mac_s2c"]]
    info["compression"] = lists["comp_s2c"]
    info["modern_client_kex"] = next((k for k in CLIENT_KEX_ORDER if k in kex_names), kex_names[0] if kex_names else None)
    return info
