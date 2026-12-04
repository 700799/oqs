"""HTTP API for instant scans: enter a host on the page, get the result back.

Used by api/scan.py (Vercel function) and serve.py (any machine with Python).
Framework-free: handle() takes the request parts and returns (status, dict).

Bot and abuse controls, in the order they are applied to a scan request:
  1. same-origin only (Origin must match Host; scripts without Origin are refused)
  2. target validation and protocol/port policy, deny list
  3. per-visitor and global rate limits
  4. proof of work: the browser must solve a signed, single-use, short-lived
     puzzle (about a second of CPU) before each scan
  5. CAPTCHA: the visitor types the characters from a generated image
     (scanner/captcha.py), or passes Cloudflare Turnstile instead when
     TURNSTILE_SECRET/TURNSTILE_SITE_KEY are set
  6. the scanner's own rules: public addresses only, results cached 30 minutes

Environment:
  SCAN_SECRET          signs puzzles; set it when running more than one instance
  SCAN_DIFFICULTY      puzzle difficulty in bits (default 16)
  PUBLIC_PROTOCOLS     tls,starttls,ssh,ike (default tls)
  TURNSTILE_SECRET, TURNSTILE_SITE_KEY   optional human check
  SCAN_ALLOW_PRIVATE=1 development only: allow loopback/private targets
"""

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request
from collections import deque

from . import captcha
from . import scan as scan_module
from .scan import denied, family, parse_target, port_allowed, target_key

CHALLENGE_TTL = 600          # seconds a puzzle and CAPTCHA image stay valid
CACHE_TTL = 30 * 60          # seconds a result is reused
VISITOR_LIMIT = (5, 300)     # scans per visitor per window (seconds)
GLOBAL_LIMIT = (40, 300)     # scans overall per window
MAX_BODY = 8192

_secret = (os.environ.get("SCAN_SECRET") or secrets.token_hex(32)).encode()
_lock = threading.Lock()
_used = {}        # challenge -> expiry
_hits = {}        # visitor -> deque of timestamps
_cache = {}       # target -> (stored_at, result)
_denylist = None


def _config():
    return {
        "difficulty": max(8, min(26, int(os.environ.get("SCAN_DIFFICULTY", "16")))),
        "protocols": [p.strip() for p in os.environ.get("PUBLIC_PROTOCOLS", "tls").split(",") if p.strip()],
        "turnstile_secret": os.environ.get("TURNSTILE_SECRET", ""),
        "turnstile_sitekey": os.environ.get("TURNSTILE_SITE_KEY", ""),
        "allow_private": os.environ.get("SCAN_ALLOW_PRIVATE") == "1",
    }


def _load_denylist():
    global _denylist
    if _denylist is None:
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "denylist.txt")
        entries = []
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    line = line.split("#", 1)[0].strip().lower()
                    if line:
                        entries.append(line)
        except OSError:
            pass
        _denylist = entries
    return _denylist


def new_challenge(now=None):
    stamp = "%d.%s" % (int(now or time.time()), secrets.token_hex(8))
    sig = hmac.new(_secret, stamp.encode(), hashlib.sha256).hexdigest()[:32]
    return "%s.%s" % (stamp, sig)


def leading_zero_bits(digest):
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        return bits + 8 - byte.bit_length()
    return bits


def check_work(challenge, nonce, difficulty, now=None):
    """Returns None when the puzzle is valid, fresh, unused and solved; else a reason."""
    now = now or time.time()
    if not isinstance(challenge, str) or not isinstance(nonce, str) or len(challenge) > 100 or len(nonce) > 32:
        return "Missing verification."
    parts = challenge.split(".")
    if len(parts) != 3 or not parts[0].isdigit():
        return "Invalid verification."
    expected = hmac.new(_secret, (parts[0] + "." + parts[1]).encode(), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(expected, parts[2]):
        return "Invalid verification."
    if not -5 <= now - int(parts[0]) <= CHALLENGE_TTL:
        return "Verification expired. Try again."
    if leading_zero_bits(hashlib.sha256(("%s:%s" % (challenge, nonce)).encode()).digest()) < difficulty:
        return "Verification failed."
    with _lock:
        for key in [k for k, exp in _used.items() if exp < now]:
            del _used[key]
        if challenge in _used:
            return "Verification already used. Try again."
        _used[challenge] = now + CHALLENGE_TTL + 5
    return None


def _over_limit(key, limit, now):
    count, window = limit
    with _lock:
        hits = _hits.setdefault(key, deque())
        while hits and hits[0] < now - window:
            hits.popleft()
        if len(hits) >= count:
            return True
        hits.append(now)
        if len(_hits) > 5000:   # bound memory
            for stale in [k for k, v in _hits.items() if not v or v[-1] < now - window]:
                del _hits[stale]
        return False


def _turnstile_ok(secret, token, ip):
    data = urllib.parse.urlencode({"secret": secret, "response": token, "remoteip": ip}).encode()
    try:
        with urllib.request.urlopen("https://challenges.cloudflare.com/turnstile/v0/siteverify", data, timeout=8) as resp:
            return bool(json.load(resp).get("success"))
    except Exception:
        return False


def _same_origin(headers):
    origin, host = headers.get("origin"), headers.get("host")
    if not origin or not host:
        return False
    return urllib.parse.urlsplit(origin).netloc.lower() == host.lower()


def handle(method, headers, body, client_ip, scanner=None):
    """headers: dict with lower-case keys. Returns (status, json-able dict)."""
    cfg = _config()
    if method == "GET":
        # Page asks: is instant scanning available, and what must I solve?
        info = {"instant": True, "challenge": new_challenge(), "difficulty": cfg["difficulty"],
                "protocols": cfg["protocols"], "cache_minutes": CACHE_TTL // 60,
                "valid_seconds": CHALLENGE_TTL, "turnstile_sitekey": "", "captcha_id": "", "captcha_image": ""}
        if cfg["turnstile_secret"] and cfg["turnstile_sitekey"]:
            info["turnstile_sitekey"] = cfg["turnstile_sitekey"]
        else:
            info["captcha_id"], info["captcha_image"] = captcha.create(_secret)
        return 200, info
    if method != "POST":
        return 405, {"error": "Method not allowed."}
    if not _same_origin(headers):
        return 403, {"error": "Forbidden."}
    try:
        if len(body) > MAX_BODY:
            raise ValueError
        data = json.loads(body)
        raw = data["target"]
        if not isinstance(raw, str) or len(raw) > 300:
            raise ValueError
        proto, host, port = parse_target(raw)
    except (ValueError, KeyError, TypeError):
        return 400, {"error": "Enter a host name such as example.com."}

    key = target_key(proto, host, port)
    if family(proto) not in cfg["protocols"]:
        return 400, {"error": "%s scanning is not enabled here." % family(proto).upper()}
    if not port_allowed(proto, port):
        return 400, {"error": "Port %d is not a standard port for this protocol." % port}
    if denied(host, _load_denylist()):
        return 403, {"error": "This host has asked not to be scanned."}

    now = time.time()
    with _lock:
        cached = _cache.get(key)
    if cached and now - cached[0] < CACHE_TTL:
        return 200, {"result": cached[1], "cached": True}

    if _over_limit("ip:" + client_ip, VISITOR_LIMIT, now):
        return 429, {"error": "Too many scans from your address. Try again in a few minutes."}
    problem = check_work(data.get("challenge"), data.get("nonce"), cfg["difficulty"], now)
    if problem:
        return 403, {"error": problem}
    if cfg["turnstile_secret"] and cfg["turnstile_sitekey"]:
        if not _turnstile_ok(cfg["turnstile_secret"], str(data.get("token", ""))[:2048], client_ip):
            return 403, {"error": "Human verification failed. Reload the page and try again."}
    else:
        # One guess per image: the proof-of-work puzzle issued with it is already spent.
        problem = captcha.verify(_secret, data.get("captcha_id"), data.get("captcha"), CHALLENGE_TTL, now)
        if problem:
            return 403, {"error": problem, "captcha_failed": True}
    if _over_limit("all", GLOBAL_LIMIT, now):
        return 429, {"error": "The scanner is busy. Try again in a few minutes."}

    result = (scanner or scan_module.scan)(key, timeout=6.0, allow_private=cfg["allow_private"])
    if result.get("refused"):
        return 400, {"error": "That host does not resolve to a public address."}
    with _lock:
        _cache[key] = (now, result)
        for stale in [k for k, v in _cache.items() if now - v[0] > CACHE_TTL]:
            del _cache[stale]
    return 200, {"result": result, "cached": False}
