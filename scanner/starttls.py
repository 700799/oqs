"""Plaintext preambles that upgrade a connection to TLS (STARTTLS and friends).

Each function reads the service greeting, asks for TLS and returns once the
server has agreed, leaving the socket ready for a ClientHello.
"""


class StartTLSError(Exception):
    pass


# protocol -> (default port, allowed ports, label)
PROTOCOLS = {
    "smtp": (25, (25, 587, 2525), "SMTP STARTTLS"),
    "imap": (143, (143,), "IMAP STARTTLS"),
    "pop3": (110, (110,), "POP3 STLS"),
    "ftp": (21, (21,), "FTP AUTH TLS"),
    "ldap": (389, (389,), "LDAP StartTLS"),
}

_LDAP_OID = b"1.3.6.1.4.1.1466.20037"
# LDAPMessage { messageID 1, extendedReq [APPLICATION 23] { requestName [0] OID } }
_LDAP_REQUEST = (bytes([0x30, len(_LDAP_OID) + 7, 0x02, 0x01, 0x01, 0x77, len(_LDAP_OID) + 2, 0x80, len(_LDAP_OID)])
                 + _LDAP_OID)


def _line(sock, limit=4096):
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise StartTLSError("connection closed during plaintext greeting")
        buf += chunk
        if len(buf) > limit:
            raise StartTLSError("oversized line in plaintext greeting")
    return buf.decode("latin-1").rstrip("\r\n")


def _reply(sock):
    """Read one SMTP/FTP style reply ('250-...' continues, '250 ...' ends)."""
    lines = []
    for _ in range(64):
        line = _line(sock)
        lines.append(line)
        if len(line) < 4 or line[3] != "-":
            return line[:3], lines
    raise StartTLSError("reply too long")


def _smtp(sock):
    code, greeting = _reply(sock)
    if code != "220":
        raise StartTLSError("unexpected SMTP greeting: %s" % greeting[-1][:80])
    sock.sendall(b"EHLO pq-scan.invalid\r\n")
    code, lines = _reply(sock)
    if code != "250":
        raise StartTLSError("EHLO rejected: %s" % lines[-1][:80])
    if not any(l[4:].strip().upper() == "STARTTLS" for l in lines):
        raise StartTLSError("server does not offer STARTTLS")
    sock.sendall(b"STARTTLS\r\n")
    code, lines = _reply(sock)
    if code != "220":
        raise StartTLSError("STARTTLS refused: %s" % lines[-1][:80])
    return greeting[0][4:]


def _imap(sock):
    greeting = _line(sock)
    if not greeting.upper().startswith("* OK"):
        raise StartTLSError("unexpected IMAP greeting: %s" % greeting[:80])
    sock.sendall(b"a1 STARTTLS\r\n")
    for _ in range(16):
        line = _line(sock)
        if line.lower().startswith("a1 "):
            if not line.upper().startswith("A1 OK"):
                raise StartTLSError("STARTTLS refused: %s" % line[:80])
            return greeting[5:]
    raise StartTLSError("no answer to STARTTLS")


def _pop3(sock):
    greeting = _line(sock)
    if not greeting.startswith("+OK"):
        raise StartTLSError("unexpected POP3 greeting: %s" % greeting[:80])
    sock.sendall(b"STLS\r\n")
    line = _line(sock)
    if not line.startswith("+OK"):
        raise StartTLSError("STLS refused: %s" % line[:80])
    return greeting[4:]


def _ftp(sock):
    code, greeting = _reply(sock)
    if code != "220":
        raise StartTLSError("unexpected FTP greeting: %s" % greeting[-1][:80])
    sock.sendall(b"AUTH TLS\r\n")
    code, lines = _reply(sock)
    if code != "234":
        raise StartTLSError("AUTH TLS refused: %s" % lines[-1][:80])
    return greeting[0][4:]


def _ldap(sock):
    sock.sendall(_LDAP_REQUEST)
    data = sock.recv(1024)
    # ExtendedResponse [APPLICATION 24] with resultCode ENUMERATED 0 (success)
    if len(data) < 10 or data[0] != 0x30 or b"\x78" not in data[:8] or b"\x0a\x01\x00" not in data:
        raise StartTLSError("LDAP StartTLS refused")
    return ""


_HANDLERS = {"smtp": _smtp, "imap": _imap, "pop3": _pop3, "ftp": _ftp, "ldap": _ldap}


def upgrade(sock, protocol):
    """Run the preamble; returns the service banner. Raises StartTLSError."""
    try:
        return _HANDLERS[protocol](sock).strip()[:200]
    except (OSError, IndexError) as exc:
        raise StartTLSError("plaintext negotiation failed: %s" % (exc or type(exc).__name__))
