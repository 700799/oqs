"""Scan orchestration: run every probe against one target and collect facts."""

import ipaddress
import re
import socket
import ssl
import struct
import time
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import assess, certinfo, ikeprobe, registry, sshprobe, starttls, tls13 as tls13mod
from .tlsprobe import build_client_hello, probe

ALL_GROUPS = list(registry.GROUPS)
PQ_GROUPS = [g for g in ALL_GROUPS if registry.GROUPS[g][1] in registry.PQ_KINDS]
CLASSICAL_GROUPS = [g for g in ALL_GROUPS if registry.GROUPS[g][1] == "classical"]
TLS13_SUITES = list(registry.TLS13_CIPHERS)
LEGACY_SUITES = list(registry.LEGACY_CIPHERS)
LEGACY_VERSIONS = [0x0300, 0x0301, 0x0302, 0x0303]

# Sent with the one HTTP request so a site operator can see what this is.
USER_AGENT = "qguard/2.0 (TLS configuration check)"

_TARGET_RE = re.compile(r"^(?:([a-z][a-z0-9+.-]*)://)?(\[[0-9a-f:]+\]|[^/:?#\s]+)(?::(\d{1,5}))?(?:[/?#].*)?$", re.I)
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.?$", re.I)

Target = namedtuple("Target", "proto host port")

# URL scheme -> (protocol, default port). No scheme means TLS on 443.
SCHEMES = {
    "https": ("tls", 443), "http": ("tls", 443), "tls": ("tls", 443), "ssl": ("tls", 443),
    "smtps": ("tls", 465), "imaps": ("tls", 993), "pop3s": ("tls", 995), "ldaps": ("tls", 636),
    "ftps": ("tls", 990),
    "ssh": ("ssh", 22), "sftp": ("ssh", 22),
    "ike": ("ike", 500), "ikev2": ("ike", 500), "ipsec": ("ike", 500),
    "submission": ("smtp", 587),
}
SCHEMES.update({name: (name, spec[0]) for name, spec in starttls.PROTOCOLS.items()})
DEFAULT_PORTS = {"tls": 443, "ssh": 22, "ike": 500}
DEFAULT_PORTS.update({name: spec[0] for name, spec in starttls.PROTOCOLS.items()})
SERVICE_LABELS = {"tls": "TLS", "ssh": "SSH", "ike": "IKEv2 / IPsec"}
SERVICE_LABELS.update({name: spec[2] for name, spec in starttls.PROTOCOLS.items()})


def family(proto):
    """Protocol family used for the --protocols switch."""
    return "starttls" if proto in starttls.PROTOCOLS else proto


def parse_target(text):
    """'https://Example.com:8443/path' -> Target('tls', 'example.com', 8443);
    'ssh://host' -> Target('ssh', 'host', 22). Raises ValueError."""
    match = _TARGET_RE.match(text.strip())
    if not match:
        raise ValueError("not a host name: %r" % text)
    scheme = (match.group(1) or "tls").lower()
    if scheme not in SCHEMES:
        raise ValueError("unsupported scheme %r in %r" % (scheme, text))
    proto, default_port = SCHEMES[scheme]
    host = match.group(2).strip("[]").lower().rstrip(".")
    port = int(match.group(3) or default_port)
    if not 0 < port < 65536:
        raise ValueError("bad port in %r" % text)
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("not a host name: %r" % text)
    if ":" not in host and not _HOST_RE.match(host):
        raise ValueError("not a host name: %r" % text)
    return Target(proto, host, port)


# Ports where TLS services normally live. Anything else needs --any-port, so the
# scanner cannot be used as a general port prober.
ALLOWED_PORTS = frozenset([
    443, 465, 563, 636, 853, 989, 990, 992, 993, 995, 1443, 2083, 2087, 2096, 3269, 4433, 4443,
    5061, 5223, 5671, 6443, 6697, 8443, 8883, 9443, 10443,
])


def is_public_address(addr):
    """True only for globally routable addresses (no loopback, RFC 1918,
    link-local, CGNAT, cloud metadata, multicast or reserved ranges)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    elif ip.version == 6 and any(ip in net for net in _TRANSLATED):
        return False
    return ip.is_global and not ip.is_multicast


# IPv6 ranges that carry an IPv4 address inside them and so can reach private IPv4 hosts through a
# translator: NAT64 (well-known and local-use prefixes), 6to4 and Teredo.
_TRANSLATED = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")]


PROTOCOL_PORTS = {"tls": ALLOWED_PORTS, "ssh": frozenset([22, 2222]), "ike": frozenset([500, 4500])}
PROTOCOL_PORTS.update({name: frozenset(spec[1]) for name, spec in starttls.PROTOCOLS.items()})


def port_allowed(proto, port):
    return port in PROTOCOL_PORTS[proto]


def denied(host, denylist):
    """Deny-list entries match the host itself and every subdomain."""
    return any(host == entry or host.endswith("." + entry) for entry in denylist)


def target_key(proto, host, port):
    name = "[%s]" % host if ":" in host else host
    if port != DEFAULT_PORTS[proto]:
        name += ":%d" % port
    return name if proto == "tls" else "%s://%s" % (proto, name)


def _resolve(host, port):
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addrs = []
    for family, _, _, _, sockaddr in sorted(infos, key=lambda i: i[0] != socket.AF_INET):
        if sockaddr[0] not in addrs:
            addrs.append(sockaddr[0])
    return addrs


def _pick_address(addrs, port, timeout):
    last = None
    for addr in addrs[:4]:
        try:
            socket.create_connection((addr, port), timeout=timeout).close()
            return addr, None
        except OSError as exc:
            last = exc
    return None, last


def _why(res):
    if res.ok:
        return "server answered with %s" % registry.VERSIONS.get(res.version, hex(res.version or 0))
    return "alert: %s" % res.alert if res.status == "alert" else (res.error or "no answer")


class Scanner:
    def __init__(self, host, port=None, timeout=8.0, workers=4, allow_private=False, proto="tls"):
        self.proto = proto
        self.port = port or DEFAULT_PORTS[proto]
        self.host, self.timeout = host, timeout
        # Mail servers throttle bursts of connections; go easier on them.
        self.workers = 2 if proto in starttls.PROTOCOLS else workers
        self.allow_private = allow_private
        self.address = None
        self.banner = None

    def _prelude(self, sock):
        """STARTTLS-style upgrade before the TLS bytes, when the protocol needs one."""
        if self.proto in starttls.PROTOCOLS:
            self.banner = starttls.upgrade(sock, self.proto) or self.banner

    # -- low level ---------------------------------------------------------
    def _probe13(self, groups, suites=None):
        hello = build_client_hello(self.host, 0x0303, suites or TLS13_SUITES, groups=groups, tls13=True)
        return probe(self.address, self.port, self.host, hello, self.timeout, prelude=self._prelude)

    def _probe_legacy(self, version, suites, groups=None, full=False):
        hello = build_client_hello(self.host, version, suites, groups=groups or CLASSICAL_GROUPS[:5],
                                   extensions=version != 0x0300)
        return probe(self.address, self.port, self.host, hello, self.timeout, full_flight=full,
                     prelude=self._prelude)

    # -- probes ------------------------------------------------------------
    def protocols(self):
        out, raw = [], {}
        for version in LEGACY_VERSIONS:
            res = self._probe_legacy(version, LEGACY_SUITES)
            ok = res.ok and res.version == version
            raw[version] = ok
            out.append({"id": registry.VERSIONS[version], "supported": ok, "detail": "" if ok else _why(res)})
        res = self._probe13(ALL_GROUPS)
        ok = res.ok and res.version == 0x0304
        raw[0x0304] = ok
        out.append({"id": "TLS 1.3", "supported": ok, "detail": "" if ok else _why(res)})
        return out, raw

    def tls13(self):
        with ThreadPoolExecutor(self.workers) as pool:
            replies = list(pool.map(lambda g: self._probe13([g]), ALL_GROUPS))
        groups, supported = [], []
        for code, res in zip(ALL_GROUPS, replies):
            name, kind, note = registry.GROUPS[code]
            ok = res.ok and res.version == 0x0304 and res.group == code
            if ok:
                supported.append(code)
            groups.append({"id": "0x%04X" % code, "name": name, "kind": kind, "note": note, "supported": ok})

        # Which group wins? Ask twice: post-quantum first (what browsers send),
        # then classical first (does the server enforce its own preference?).
        sup_pq = [g for g in supported if g in PQ_GROUPS]
        sup_other = [g for g in supported if g not in PQ_GROUPS]
        info = {"groups": groups, "selected_pq_first": None, "selected_pq_first_kind": None,
                "selected_classical_first": None, "pq_enforced": False}
        if supported:
            first = self._probe13(sup_pq + sup_other)
            if first.ok and first.group is not None:
                info["selected_pq_first"] = registry.group_name(first.group)
                info["selected_pq_first_kind"] = registry.group_kind(first.group)
            if sup_pq and sup_other:
                second = self._probe13(sup_other + sup_pq)
                if second.ok and second.group is not None:
                    info["selected_classical_first"] = registry.group_name(second.group)
                    info["pq_enforced"] = registry.group_kind(second.group) in registry.PQ_KINDS
            elif first.ok and first.group is not None:
                info["selected_classical_first"] = info["selected_pq_first"]
                info["pq_enforced"] = bool(sup_pq)

        # Cipher suites: offer everything, strike the winner, repeat.
        remaining, ciphers = list(TLS13_SUITES), []
        while remaining and supported:
            res = self._probe13(supported, remaining)
            if not (res.ok and res.cipher in remaining):
                break
            ciphers.append(registry.describe_cipher(res.cipher))
            remaining.remove(res.cipher)
        info["ciphers"] = ciphers
        return info

    def legacy(self, version):
        """Enumerate cipher suites and curves at the highest pre-1.3 version."""
        info = {"version": registry.VERSIONS[version], "ciphers": [], "curves": [],
                "default_curve": None, "dh_bits": None, "kex_signature": None}
        certs = []
        remaining = list(LEGACY_SUITES)
        while remaining:
            res = self._probe_legacy(version, remaining, full=True)
            if not (res.ok and res.version == version and res.cipher in remaining):
                break
            desc = registry.describe_cipher(res.cipher)
            info["ciphers"].append(desc)
            remaining.remove(res.cipher)
            certs = certs or res.certs
            if res.kex_curve is not None and info["default_curve"] is None:
                info["default_curve"] = registry.group_name(res.kex_curve)
            if res.dh_bits and (info["dh_bits"] is None or res.dh_bits < info["dh_bits"]):
                info["dh_bits"] = res.dh_bits
            if res.kex_sig is not None and info["kex_signature"] is None:
                info["kex_signature"] = registry.SIG_SCHEMES.get(res.kex_sig, "0x%04X" % res.kex_sig)

        ecdhe = [int(c["id"], 16) for c in info["ciphers"] if c["kex"] == "ECDHE"]
        # Offer every curve, note the one the server uses, strike it, repeat.
        curves, found = list(registry.TLS12_CURVES), []
        while ecdhe and curves:
            res = self._probe_legacy(version, ecdhe, groups=curves, full=True)
            if not (res.ok and res.kex_curve in curves):
                break
            found.append(res.kex_curve)
            curves.remove(res.kex_curve)
        info["curves"] = [registry.group_name(g) for g in registry.TLS12_CURVES if g in found]
        return info, certs

    def pq_handshake(self, info):
        """Complete a real handshake with the server's post-quantum group, which
        proves the lattice key exchange works and is not merely advertised.
        Returns ({"group", "verified", "error"} or None, certificates)."""
        able = [g for g in info["groups"] if g["supported"] and int(g["id"], 16) in tls13mod.SUPPORTED]
        if not able:
            return None, []
        target = next((g for g in able if g["name"] == info["selected_pq_first"]), able[0])
        try:
            got = tls13mod.handshake(self.address, self.port, self.host, int(target["id"], 16),
                                     self.timeout, prelude=self._prelude)
            return {"group": target["name"], "verified": True, "error": None}, got["certs"]
        except (OSError, ValueError, starttls.StartTLSError) as exc:
            return {"group": target["name"], "verified": False, "error": str(exc) or type(exc).__name__}, []

    def _wrap(self, context, alpn):
        context.set_alpn_protocols(alpn)
        sock = socket.create_connection((self.address, self.port), timeout=self.timeout)
        try:
            self._prelude(sock)
            return context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise

    def full_handshake(self):
        """Complete a real handshake with the stdlib to read the certificate
        chain (encrypted in TLS 1.3), check trust, and learn the ALPN protocol."""
        conn = {"library": ssl.OPENSSL_VERSION}
        cert = {"chain": [], "trusted": None, "trust_error": None}
        ders = []
        try:
            with self._wrap(ssl.create_default_context(), ["h2", "http/1.1"]) as tls:
                cert["trusted"] = True
                ders = self._chain(tls)
                self._describe_conn(tls, conn)
        except ssl.SSLCertVerificationError as exc:
            cert["trusted"] = False
            cert["trust_error"] = exc.verify_message or str(exc)
        except (OSError, ssl.SSLError, starttls.StartTLSError) as exc:
            conn["error"] = str(exc)
        if not ders:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
                ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            except (ssl.SSLError, ValueError):
                pass
            try:
                with self._wrap(ctx, ["h2", "http/1.1"]) as tls:
                    ders = self._chain(tls)
                    self._describe_conn(tls, conn)
                    conn.pop("error", None)
            except (OSError, ssl.SSLError, starttls.StartTLSError) as exc:
                conn.setdefault("error", str(exc))
        return conn, cert, ders

    @staticmethod
    def _chain(tls):
        getter = getattr(tls, "get_unverified_chain", None)
        chain = getter() if getter else None
        if chain:
            return [c if isinstance(c, bytes) else c.public_bytes() for c in chain]
        leaf = tls.getpeercert(binary_form=True)
        return [leaf] if leaf else []

    @staticmethod
    def _describe_conn(tls, conn):
        cipher = tls.cipher() or (None, None, None)
        conn.update({"version": tls.version(), "cipher": cipher[0], "alpn": tls.selected_alpn_protocol()})
        group = getattr(tls, "group", None)  # Python 3.15+
        if callable(group):
            try:
                conn["group"] = group()
            except (ssl.SSLError, ValueError):
                pass

    def http(self):
        """One HEAD request to fingerprint the serving stack."""
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with self._wrap(ctx, ["http/1.1"]) as tls:
                tls.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                             "Accept: */*\r\nConnection: close\r\n\r\n" % (self.host, USER_AGENT)).encode())
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
        except (OSError, ssl.SSLError):
            return None
        lines = data.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        if not lines or not lines[0].startswith("HTTP/"):
            return None
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers.setdefault(key.strip().lower(), value.strip()[:300])
        parts = lines[0].split(" ", 2)
        alt_svc = headers.get("alt-svc")
        return {
            "status": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None,
            "server": headers.get("server"),
            "powered_by": headers.get("x-powered-by"),
            "via": headers.get("via"),
            "hsts": headers.get("strict-transport-security"),
            "alt_svc": alt_svc,
            "http3": bool(alt_svc and re.search(r"\bh3(-\d+)?=", alt_svc)),
            "stack": fingerprint_stack(headers),
        }

    # -- driver ------------------------------------------------------------
    def run(self):
        started = time.time()
        result = {
            "target": target_key(self.proto, self.host, self.port), "host": self.host, "port": self.port,
            "protocol": family(self.proto),
            "service": SERVICE_LABELS[self.proto],
            "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "status": "error", "error": None,
        }
        try:
            addrs = _resolve(self.host, self.port)
        except OSError as exc:
            result["error"] = "DNS lookup failed: %s" % (exc.strerror or exc)
            return result
        if not self.allow_private:
            # Checked on the resolved addresses, and we connect to exactly these,
            # so a public name pointing at an internal IP is refused too.
            addrs = [a for a in addrs if is_public_address(a)]
            if not addrs:
                result["error"] = "refused: %s does not resolve to a public address" % self.host
                result["refused"] = True
                return result
        result["addresses"] = addrs
        if self.proto == "ike":
            return self._run_ike(result, addrs[0], started)
        self.address, err = _pick_address(addrs, self.port, self.timeout)
        if not self.address:
            result["error"] = "TCP connection to port %d failed: %s" % (self.port, err)
            return result
        result["address"] = self.address
        if self.proto == "ssh":
            return self._run_ssh(result, started)

        result["protocols"], raw = self.protocols()
        if not any(raw.values()):
            details = {p["detail"] for p in result["protocols"]}
            result["error"] = "No TLS handshake succeeded (%s)" % "; ".join(sorted(details))
            return result
        result["status"] = "ok"

        result["tls13"] = self.tls13() if raw[0x0304] else None
        certs = []
        legacy_versions = [v for v in reversed(LEGACY_VERSIONS) if raw[v]]
        if legacy_versions:
            result["tls12"], certs = self.legacy(legacy_versions[0])
        else:
            result["tls12"] = None

        conn, cert, ders = self.full_handshake()
        if result["tls13"]:
            pq, pq_certs = self.pq_handshake(result["tls13"])
            if pq and pq["verified"]:
                conn["group"] = pq["group"]
                ders = ders or pq_certs
            elif pq and conn.get("error"):
                # Neither handshake worked, so the failure says nothing about ML-KEM in particular.
                pq["verified"] = None
            result["tls13"]["pq_handshake"] = pq
        cert["chain"] = certinfo.describe_chain(ders or certs)
        cert["source"] = "handshake" if ders else ("TLS 1.2 flight" if certs else None)
        result["connection"] = conn
        result["certificate"] = cert
        result["http"] = self.http() if self.proto == "tls" else None
        result["banner"] = self.banner
        result["assessment"] = assess.assess(result)
        result["duration_s"] = round(time.time() - started, 1)
        return result


    def _run_ssh(self, result, started):
        try:
            result["ssh"] = sshprobe.probe(self.address, self.port, self.timeout)
        except (OSError, EOFError, ValueError, struct.error) as exc:
            result["error"] = "SSH probe failed: %s" % (exc or type(exc).__name__)
            return result
        result["status"] = "ok"
        result["assessment"] = assess.assess_ssh(result)
        result["duration_s"] = round(time.time() - started, 1)
        return result

    def _run_ike(self, result, address, started):
        result["address"] = self.address = address
        try:
            result["ike"] = ikeprobe.probe(address, self.port, min(self.timeout, 3.0))
        except (OSError, ValueError) as exc:
            result["error"] = str(exc) or type(exc).__name__
            return result
        result["status"] = "ok"
        result["assessment"] = assess.assess_ike(result)
        result["duration_s"] = round(time.time() - started, 1)
        return result


_STACK_HINTS = [
    ("cf-ray", None, "Cloudflare"),
    ("x-amz-cf-id", None, "Amazon CloudFront"),
    ("x-amz-request-id", None, "Amazon S3"),
    ("x-served-by", "cache-", "Fastly"),
    ("x-akamai-transformed", None, "Akamai"),
    ("x-vercel-id", None, "Vercel"),
    ("x-nf-request-id", None, "Netlify"),
    ("x-github-request-id", None, "GitHub"),
    ("x-azure-ref", None, "Azure Front Door"),
    ("x-goog-generation", None, "Google Cloud Storage"),
    ("fly-request-id", None, "Fly.io"),
    ("server", "cloudflare", "Cloudflare"),
    ("server", "akamaighost", "Akamai"),
    ("server", "cloudfront", "Amazon CloudFront"),
    ("server", "awselb", "AWS Elastic Load Balancing"),
    ("server", "gws", "Google Front End"),
    ("server", "gse", "Google Front End"),
    ("server", "esf", "Google Front End"),
    ("server", "nginx", "nginx"),
    ("server", "openresty", "OpenResty (nginx)"),
    ("server", "apache", "Apache httpd"),
    ("server", "microsoft-iis", "Microsoft IIS"),
    ("server", "litespeed", "LiteSpeed"),
    ("server", "caddy", "Caddy"),
    ("server", "envoy", "Envoy"),
    ("server", "varnish", "Varnish"),
    ("via", "varnish", "Varnish"),
    ("via", "google", "Google Front End"),
    ("server", "gitlab", "GitLab Pages"),
]


def fingerprint_stack(headers):
    found = []
    for header, needle, label in _STACK_HINTS:
        value = headers.get(header)
        if value is not None and (needle is None or needle in value.lower()) and label not in found:
            found.append(label)
    return found


def scan(target, timeout=8.0, allow_private=False):
    proto, host, port = parse_target(target)
    try:
        return Scanner(host, port, timeout=timeout, allow_private=allow_private, proto=proto).run()
    except Exception as exc:  # never let one host abort a batch
        return {"target": target_key(proto, host, port), "host": host, "port": port, "status": "error",
                "protocol": family(proto), "service": SERVICE_LABELS[proto],
                "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "error": "scanner error: %s: %s" % (type(exc).__name__, exc)}
