/**
 * What to change on a server that gives its clients no post-quantum key exchange.
 *
 * The groups and their order are those of TLSRef's guideline 6.0 (https://tlsref.org, the successor
 * of Mozilla's server-side TLS guide). The settings are our own and were each tried on the real
 * server: with them, qguard completes an ML-KEM handshake, or for strongSwan sees it
 * negotiated. python/qguard/advice.py holds the same table.
 */
export const SOURCE = 'https://configurator.tlsref.org';
const GROUPS = 'X25519MLKEM768:X25519:prime256v1:secp384r1';
const OPENSSL = 'OpenSSL 3.5 or later';

export const WEB = [
  { software: 'nginx', where: 'http block of nginx.conf', needs: OPENSSL, setting: `ssl_ecdh_curve ${GROUPS};` },
  { software: 'Apache', where: 'main server configuration, outside any virtual host', needs: OPENSSL, setting: `SSLOpenSSLConfCmd Curves ${GROUPS}` },
  { software: 'HAProxy', where: 'global section of haproxy.cfg', needs: OPENSSL, setting: `ssl-default-bind-curves ${GROUPS}` },
  { software: 'Caddy', where: 'tls block of the site in the Caddyfile', needs: 'Caddy 2.10 or later, where this is the default', setting: 'curves x25519mlkem768 x25519 secp256r1 secp384r1' },
];
export const SMTP = [{ software: 'Postfix', where: 'main.cf', needs: `${OPENSSL}; Postfix 3.10 leaves ML-KEM out without this setting`,
  setting: `tls_eecdh_auto_curves = ${GROUPS.replaceAll(':', ' ')}` }];
export const MAILBOX = [{ software: 'Dovecot', where: 'dovecot.conf', needs: OPENSSL, setting: `ssl_curve_list = ${GROUPS}` }];
export const SSH = [{ software: 'OpenSSH', where: 'sshd_config', needs: 'OpenSSH 9.9 or later; the default since 10.0', setting: 'KexAlgorithms ^mlkem768x25519-sha256' }];
export const IKE = [{ software: 'strongSwan', where: 'connection in swanctl.conf', needs: 'strongSwan 6.0 or later, on both ends of the tunnel',
  setting: 'proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768' }];

// What fingerprinting calls servers people run themselves. Any other name is a hosting service.
const OWN = /nginx|Apache|Caddy|IIS|LiteSpeed|Envoy|Varnish/;

const advice = (text, settings, source = null) => ({ text, settings, source: settings.length ? source : null });

/** `tls13`: does the server speak TLS 1.3 at all? */
export function tls(result, tls13) {
  const stack = result.http?.stack ?? [], service = result.service ?? '', { port } = result;
  const hosted = stack.find((name) => !OWN.test(name));
  if (hosted) {
    return advice(`${hosted} answers for this site, so its key exchange is a setting of that service, not of your own ` +
      'server. Look for the TLS version or security policy options there.', []);
  }
  let settings;
  if (service.startsWith('SMTP') || port === 465) settings = SMTP;
  else if (/^(IMAP|POP3)/.test(service) || [993, 995].includes(port)) settings = MAILBOX;
  else if (/^(FTP|LDAP)/.test(service) || [636, 989, 990].includes(port)) settings = [];
  else {
    settings = WEB.filter((s) => stack.some((name) => name.includes(s.software)));
    if (!settings.length && !stack.length) settings = WEB;
  }
  return advice((tls13 ? '' : 'Turn on TLS 1.3 first: ML-KEM works only there. ') +
    'Use a TLS library with ML-KEM, such as OpenSSL 3.5 or later, and put the group X25519MLKEM768 first, ' +
    'with classical groups after it for older clients. A library without ML-KEM can refuse to start with ' +
    'such a setting.', settings, SOURCE);
}

export function ssh(result) {
  const software = result.ssh?.software || '';
  return advice('Use SSH software that offers mlkem768x25519-sha256 and put that method first. Clients that do not ' +
    'know it still connect with a classical one.', !software || software.includes('OpenSSH') ? SSH : []);
}

export function ike(result) {
  const old = result.ike?.ike_version === 'IKEv1';
  return advice((old ? 'Move to IKEv2 first: IKEv1 has no post-quantum key exchange. ' : '') +
    'Add ML-KEM as an additional key exchange (RFC 9370). Both gateways need software that supports it.', IKE);
}
