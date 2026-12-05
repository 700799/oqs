// Plaintext preambles that upgrade a connection to TLS (STARTTLS and friends).
// Each reads the greeting, asks for TLS, and returns the service banner once
// the server has agreed, leaving the stream ready for a ClientHello.

import { ascii, concat } from './bytes.js';

export class StartTLSError extends Error {}

// protocol -> [default port, allowed ports, label]
export const PROTOCOLS = {
  smtp: [25, [25, 587, 2525], 'SMTP STARTTLS'],
  imap: [143, [143], 'IMAP STARTTLS'],
  pop3: [110, [110], 'POP3 STLS'],
  ftp: [21, [21], 'FTP AUTH TLS'],
  ldap: [389, [389], 'LDAP StartTLS'],
};

const LDAP_OID = ascii('1.3.6.1.4.1.1466.20037');
// LDAPMessage { messageID 1, extendedReq [APPLICATION 23] { requestName [0] OID } }
const LDAP_REQUEST = concat(Uint8Array.of(0x30, LDAP_OID.length + 7, 0x02, 0x01, 0x01, 0x77, LDAP_OID.length + 2, 0x80, LDAP_OID.length), LDAP_OID);
const send = (stream, line) => stream.write(ascii(line + '\r\n'));

/** One SMTP/FTP style reply ('250-...' continues, '250 ...' ends). */
async function reply(stream) {
  const lines = [];
  for (let i = 0; i < 64; i++) {
    const line = await stream.readLine();
    lines.push(line);
    if (line.length < 4 || line[3] !== '-') return [line.slice(0, 3), lines];
  }
  throw new StartTLSError('reply too long');
}

const HANDLERS = {
  async smtp(stream) {
    const [code, greeting] = await reply(stream);
    if (code !== '220') throw new StartTLSError(`unexpected SMTP greeting: ${greeting.at(-1).slice(0, 80)}`);
    await send(stream, 'EHLO pq-scan.invalid');
    const [ehlo, lines] = await reply(stream);
    if (ehlo !== '250') throw new StartTLSError(`EHLO rejected: ${lines.at(-1).slice(0, 80)}`);
    if (!lines.some((l) => l.slice(4).trim().toUpperCase() === 'STARTTLS')) throw new StartTLSError('server does not offer STARTTLS');
    await send(stream, 'STARTTLS');
    const [go, last] = await reply(stream);
    if (go !== '220') throw new StartTLSError(`STARTTLS refused: ${last.at(-1).slice(0, 80)}`);
    return greeting[0].slice(4);
  },
  async imap(stream) {
    const greeting = await stream.readLine();
    if (!greeting.toUpperCase().startsWith('* OK')) throw new StartTLSError(`unexpected IMAP greeting: ${greeting.slice(0, 80)}`);
    await send(stream, 'a1 STARTTLS');
    for (let i = 0; i < 16; i++) {
      const line = await stream.readLine();
      if (line.toLowerCase().startsWith('a1 ')) {
        if (!line.toUpperCase().startsWith('A1 OK')) throw new StartTLSError(`STARTTLS refused: ${line.slice(0, 80)}`);
        return greeting.slice(5);
      }
    }
    throw new StartTLSError('no answer to STARTTLS');
  },
  async pop3(stream) {
    const greeting = await stream.readLine();
    if (!greeting.startsWith('+OK')) throw new StartTLSError(`unexpected POP3 greeting: ${greeting.slice(0, 80)}`);
    await send(stream, 'STLS');
    const line = await stream.readLine();
    if (!line.startsWith('+OK')) throw new StartTLSError(`STLS refused: ${line.slice(0, 80)}`);
    return greeting.slice(4);
  },
  async ftp(stream) {
    const [code, greeting] = await reply(stream);
    if (code !== '220') throw new StartTLSError(`unexpected FTP greeting: ${greeting.at(-1).slice(0, 80)}`);
    await send(stream, 'AUTH TLS');
    const [auth, lines] = await reply(stream);
    if (auth !== '234') throw new StartTLSError(`AUTH TLS refused: ${lines.at(-1).slice(0, 80)}`);
    return greeting[0].slice(4);
  },
  async ldap(stream) {
    await stream.write(LDAP_REQUEST);
    const head = await stream.readExact(2);
    const body = await stream.readExact(head[1] < 0x80 ? head[1] : 12);
    // ExtendedResponse [APPLICATION 24] with resultCode ENUMERATED 0 (success)
    const text = Array.from(body).join(',');
    if (head[0] !== 0x30 || !body.subarray(0, 6).includes(0x78) || !text.includes('10,1,0')) throw new StartTLSError('LDAP StartTLS refused');
    return '';
  },
};

/** Run the preamble; returns the service banner. Throws StartTLSError. */
export async function upgrade(stream, protocol) {
  try {
    return (await HANDLERS[protocol](stream)).trim().slice(0, 200);
  } catch (err) {
    if (err instanceof StartTLSError) throw err;
    throw new StartTLSError(`plaintext negotiation failed: ${err.message || err.name}`);
  }
}
