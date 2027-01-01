// Byte helpers shared by every probe. Uint8Array only, so the same code runs
// on Cloudflare Workers and Node.

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let pos = 0;
  for (const p of parts) { out.set(p, pos); pos += p.length; }
  return out;
}
export const u16 = (n) => Uint8Array.of((n >> 8) & 255, n & 255);
export const u24 = (n) => Uint8Array.of((n >> 16) & 255, (n >> 8) & 255, n & 255);
export const u32 = (n) => Uint8Array.of((n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255);
const LEN = { 1: (n) => Uint8Array.of(n), 2: u16, 3: u24, 4: u32 };
/** Length-prefixed vector. */
export const vec = (data, lenBytes) => concat(LEN[lenBytes](data.length), data);
export const ascii = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 255);
export const latin1 = (b) => { let s = ''; for (const c of b) s += String.fromCharCode(c); return s; };
export const hex = (b) => Array.from(b, (c) => c.toString(16).padStart(2, '0')).join('');
export const fromHex = (s) => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
export const random = (n) => crypto.getRandomValues(new Uint8Array(n));
export const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
export const randomInt = (lo, hi) => lo + (crypto.getRandomValues(new Uint32Array(1))[0] % (hi - lo + 1));

/** Bounds-checked cursor over a byte array. Overruns throw RangeError. */
export class Reader {
  constructor(buf, pos = 0) { this.buf = buf; this.pos = pos; }
  get left() { return this.buf.length - this.pos; }
  need(n) { if (n < 0 || this.left < n) throw new RangeError('truncated data'); }
  u8() { this.need(1); return this.buf[this.pos++]; }
  u16() { this.need(2); const v = (this.buf[this.pos] << 8) | this.buf[this.pos + 1]; this.pos += 2; return v; }
  u24() { this.need(3); const v = (this.buf[this.pos] << 16) | (this.buf[this.pos + 1] << 8) | this.buf[this.pos + 2]; this.pos += 3; return v; }
  u32() { return this.u16() * 65536 + this.u16(); }
  bytes(n) { this.need(n); const v = this.buf.subarray(this.pos, this.pos + n); this.pos += n; return v; }
  skip(n) { this.need(n); this.pos += n; }
  vec(lenBytes) { return this.bytes(lenBytes === 1 ? this.u8() : lenBytes === 2 ? this.u16() : this.u24()); }
}

export class TimeoutError extends Error { constructor() { super('timeout'); this.name = 'TimeoutError'; } }
export class ClosedError extends Error { constructor(m = 'connection closed by peer') { super(m); this.name = 'ClosedError'; } }

/** Buffered reads with a per-operation timeout over a net adapter socket. */
export class Stream {
  // Each read may take timeoutMs, and all of them together twice that: a server that
  // sends a byte now and then must not hold the connection open for ever.
  constructor(sock, timeoutMs) { this.sock = sock; this.timeoutMs = timeoutMs; this.end = Date.now() + 2 * timeoutMs; this.buf = new Uint8Array(0); }
  async fill() {
    let timer;
    const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new TimeoutError()), Math.max(0, Math.min(this.timeoutMs, this.end - Date.now()))); });
    try {
      const chunk = await Promise.race([this.sock.read(), timeout]);
      if (!chunk) throw new ClosedError();
      this.buf = concat(this.buf, chunk);
    } finally { clearTimeout(timer); }
  }
  async readExact(n) {
    while (this.buf.length < n) await this.fill();
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }
  async readLine(limit = 4096) {
    for (;;) {
      const nl = this.buf.indexOf(10);
      if (nl >= 0) {
        const line = latin1(this.buf.subarray(0, nl)).replace(/\r$/, '');
        this.buf = this.buf.subarray(nl + 1);
        return line;
      }
      if (this.buf.length > limit) throw new Error('oversized line');
      await this.fill();
    }
  }
  write(data) { return this.sock.write(data); }
  close() { try { this.sock.close(); } catch { /* already closed */ } }
}
