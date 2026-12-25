"""What to change on a server that gives its clients no post-quantum key exchange.

The groups and their order are those of TLSRef's guideline 6.0 (https://tlsref.org, the successor
of Mozilla's server-side TLS guide). The settings are our own and were each tried on the real
server: with them, qguard completes an ML-KEM handshake, or for strongSwan sees it
negotiated. src/advice.js holds the same table.
"""
import re

SOURCE = "https://configurator.tlsref.org"
GROUPS = "X25519MLKEM768:X25519:prime256v1:secp384r1"
_OPENSSL = "OpenSSL 3.5 or later"

WEB = [
    {"software": "nginx", "where": "http block of nginx.conf", "needs": _OPENSSL, "setting": "ssl_ecdh_curve %s;" % GROUPS},
    {"software": "Apache", "where": "main server configuration, outside any virtual host", "needs": _OPENSSL, "setting": "SSLOpenSSLConfCmd Curves %s" % GROUPS},
    {"software": "HAProxy", "where": "global section of haproxy.cfg", "needs": _OPENSSL, "setting": "ssl-default-bind-curves %s" % GROUPS},
    {"software": "Caddy", "where": "tls block of the site in the Caddyfile", "needs": "Caddy 2.10 or later, where this is the default",
     "setting": "curves x25519mlkem768 x25519 secp256r1 secp384r1"},
]
SMTP = [{"software": "Postfix", "where": "main.cf", "needs": _OPENSSL + "; Postfix 3.10 leaves ML-KEM out without this setting",
         "setting": "tls_eecdh_auto_curves = %s" % GROUPS.replace(":", " ")}]
MAILBOX = [{"software": "Dovecot", "where": "dovecot.conf", "needs": _OPENSSL, "setting": "ssl_curve_list = %s" % GROUPS}]
SSH = [{"software": "OpenSSH", "where": "sshd_config", "needs": "OpenSSH 9.9 or later; the default since 10.0",
        "setting": "KexAlgorithms ^mlkem768x25519-sha256"}]
IKE = [{"software": "strongSwan", "where": "connection in swanctl.conf", "needs": "strongSwan 6.0 or later, on both ends of the tunnel",
        "setting": "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768"}]

# What fingerprinting calls servers people run themselves. Any other name is a hosting service.
_OWN = re.compile("nginx|Apache|Caddy|IIS|LiteSpeed|Envoy|Varnish")


def _advice(text, settings, source=None):
    return {"text": text, "settings": settings, "source": source if settings else None}


def tls(result, tls13):
    """`tls13`: does the server speak TLS 1.3 at all?"""
    stack = (result.get("http") or {}).get("stack") or []
    service, port = result.get("service") or "", result.get("port")
    hosted = next((name for name in stack if not _OWN.search(name)), None)
    if hosted:
        return _advice("%s answers for this site, so its key exchange is a setting of that service, not of your own "
                       "server. Look for the TLS version or security policy options there." % hosted, [])
    if service.startswith("SMTP") or port == 465:
        settings = SMTP
    elif service.startswith(("IMAP", "POP3")) or port in (993, 995):
        settings = MAILBOX
    elif service.startswith(("FTP", "LDAP")) or port in (636, 989, 990):
        settings = []
    else:
        settings = [s for s in WEB if any(s["software"] in name for name in stack)] or ([] if stack else WEB)
    return _advice(("" if tls13 else "Turn on TLS 1.3 first: ML-KEM works only there. ") +
                   "Use a TLS library with ML-KEM, such as OpenSSL 3.5 or later, and put the group X25519MLKEM768 first, "
                   "with classical groups after it for older clients. A library without ML-KEM can refuse to start with "
                   "such a setting.", settings, SOURCE)


def ssh(result):
    software = (result.get("ssh") or {}).get("software") or ""
    return _advice("Use SSH software that offers mlkem768x25519-sha256 and put that method first. Clients that do not "
                   "know it still connect with a classical one.", SSH if not software or "OpenSSH" in software else [])


def ike(result):
    old = (result.get("ike") or {}).get("ike_version") == "IKEv1"
    return _advice(("Move to IKEv2 first: IKEv1 has no post-quantum key exchange. " if old else "") +
                   "Add ML-KEM as an additional key exchange (RFC 9370). Both gateways need software that supports it.", IKE)
