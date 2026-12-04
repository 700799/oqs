"""Built-in image CAPTCHA: no account, no third party, no dependencies.

A short code is drawn into a small PNG with a bitmap font, then jittered,
sheared, warped and overlaid with lines and speckle. The image is the only
place the code appears; the accompanying id is an HMAC over the code, so the
server stays stateless.

This stops casual bots and scripts. It will not stop someone willing to run
OCR against it, which is why it is layered with proof of work and rate limits,
and why Cloudflare Turnstile can replace it (set TURNSTILE_SECRET and
TURNSTILE_SITE_KEY).
"""

import base64
import hashlib
import hmac
import math
import secrets
import struct
import time
import zlib

ALPHABET = "ACDEHJKLMNPTUWXY34679"      # no look-alikes (0/O, 1/I, 5/S, 8/B, 2/Z, G/6, Q, V/U, F/P/R)
LENGTH = 5
WIDTH, HEIGHT = 220, 76

_FONT = {
    "A": "01110 10001 10001 11111 10001 10001 10001", "C": "01110 10001 10000 10000 10000 10001 01110",
    "D": "11110 10001 10001 10001 10001 10001 11110", "E": "11111 10000 10000 11110 10000 10000 11111",
    "F": "11111 10000 10000 11110 10000 10000 10000", "H": "10001 10001 10001 11111 10001 10001 10001",
    "J": "00111 00010 00010 00010 00010 10010 01100", "K": "10001 10010 10100 11000 10100 10010 10001",
    "L": "10000 10000 10000 10000 10000 10000 11111", "M": "10001 11011 10101 10101 10001 10001 10001",
    "N": "10001 11001 10101 10011 10001 10001 10001", "P": "11110 10001 10001 11110 10000 10000 10000",
    "R": "11110 10001 10001 11110 10100 10010 10001", "T": "11111 00100 00100 00100 00100 00100 00100",
    "U": "10001 10001 10001 10001 10001 10001 01110", "V": "10001 10001 10001 10001 10001 01010 00100",
    "W": "10001 10001 10001 10101 10101 11011 10001", "X": "10001 10001 01010 00100 01010 10001 10001",
    "Y": "10001 10001 01010 00100 00100 00100 00100", "3": "11110 00001 00001 01110 00001 00001 11110",
    "4": "00010 00110 01010 10010 11111 00010 00010", "6": "00110 01000 10000 11110 10001 10001 01110",
    "7": "11111 00001 00010 00100 01000 01000 01000", "9": "01110 10001 10001 01111 00001 00010 01100",
}
_rng = secrets.SystemRandom()


def random_text():
    return "".join(_rng.choice(ALPHABET) for _ in range(LENGTH))


def normalise(answer):
    return "".join(ch for ch in str(answer).upper() if ch.isalnum())[:16]


def sign(secret, answer, now=None):
    """Opaque id binding a timestamp and nonce to the expected answer."""
    stamp = "%d.%s" % (int(now or time.time()), secrets.token_hex(8))
    mac = hmac.new(secret, ("captcha:%s:%s" % (stamp, normalise(answer))).encode(), hashlib.sha256).hexdigest()[:32]
    return "%s.%s" % (stamp, mac)


def verify(secret, captcha_id, answer, ttl, now=None):
    """None if `answer` matches `captcha_id` and it is still fresh; else a reason."""
    now = now or time.time()
    if not isinstance(captcha_id, str) or len(captcha_id) > 100 or not isinstance(answer, str):
        return "Type the characters from the image."
    parts = captcha_id.split(".")
    if len(parts) != 3 or not parts[0].isdigit():
        return "Invalid verification."
    if not -5 <= now - int(parts[0]) <= ttl:
        return "The image expired. Here is a new one."
    expected = hmac.new(secret, ("captcha:%s.%s:%s" % (parts[0], parts[1], normalise(answer))).encode(),
                        hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(expected, parts[2]):
        return "Those characters did not match. Here is a new image."
    return None


def _png(pixels):
    raw = b"".join(b"\x00" + bytes(row) for row in pixels)

    def chunk(kind, data):
        return struct.pack("!I", len(data)) + kind + data + struct.pack("!I", zlib.crc32(kind + data))

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack("!IIBBBBB", WIDTH, HEIGHT, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def render(text):
    """Draw `text` as a distorted greyscale PNG; returns the PNG bytes."""
    canvas = [[0.0] * WIDTH for _ in range(HEIGHT)]   # ink amount 0..1
    x = _rng.randint(6, 10)
    for ch in text:
        rows = _FONT[ch].split()
        cell = 7
        top = _rng.randint(6, HEIGHT - 7 * cell - 6)
        shear = _rng.uniform(-0.22, 0.22)
        for r, bits in enumerate(rows):
            for c, bit in enumerate(bits):
                if bit != "1":
                    continue
                for dy in range(cell):
                    yy = top + r * cell + dy
                    shift = int(shear * (r * cell + dy - 3.5 * cell))
                    for dx in range(cell):
                        xx = x + c * cell + dx + shift
                        if 0 <= xx < WIDTH and 0 <= yy < HEIGHT:
                            canvas[yy][xx] = 1.0
        x += 5 * cell + _rng.randint(4, 7)

    # Wavy horizontal and vertical displacement.
    amp_x, amp_y = _rng.uniform(1.0, 2.2), _rng.uniform(1.0, 2.5)
    per_x, per_y = _rng.uniform(45, 80), _rng.uniform(70, 120)
    ph_x, ph_y = _rng.uniform(0, 6.28), _rng.uniform(0, 6.28)
    warped = [[0.0] * WIDTH for _ in range(HEIGHT)]
    for yy in range(HEIGHT):
        dx = int(round(amp_x * math.sin(yy / per_x * 6.28 + ph_x)))
        for xx in range(WIDTH):
            sy = yy + int(round(amp_y * math.sin(xx / per_y * 6.28 + ph_y)))
            sx = xx + dx
            if 0 <= sx < WIDTH and 0 <= sy < HEIGHT:
                warped[yy][xx] = canvas[sy][sx]

    # Strike-through curves, in ink and in background colour.
    for ink in (1.0, 1.0, 0.0):
        y0, y1 = _rng.uniform(10, HEIGHT - 10), _rng.uniform(10, HEIGHT - 10)
        bend, thick = _rng.uniform(-14, 14), 1
        for xx in range(WIDTH):
            t = xx / (WIDTH - 1)
            yy = int(y0 + (y1 - y0) * t + bend * math.sin(t * 3.14))
            for k in range(thick):
                if 0 <= yy + k < HEIGHT:
                    warped[yy + k][xx] = ink

    pixels = []
    for row in warped:
        out = []
        for value in row:
            if _rng.random() < 0.012:
                value = 1.0 - value                      # speckle
            shade = 44 if value > 0.5 else 232
            out.append(max(0, min(255, shade + _rng.randint(-22, 22))))
        pixels.append(out)
    return _png(pixels)


def create(secret):
    """Returns (captcha_id, data_uri). The answer is not returned anywhere else."""
    text = random_text()
    image = base64.b64encode(render(text)).decode("ascii")
    return sign(secret, text), "data:image/png;base64," + image
