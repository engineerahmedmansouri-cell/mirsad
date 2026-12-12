// TLS probe. Node only, because it needs a raw socket.
//
// Two connections are opened: one normal handshake to read the certificate and
// the negotiated protocol, and one restricted to TLS 1.0/1.1 to see whether the
// server still accepts them. Nothing is sent over either connection.

import { connect } from 'node:tls';

/**
 * @param {{host: string, port?: number, servername?: string, timeoutMs?: number, minVersion?: string, maxVersion?: string}} options
 * @returns {Promise<{connected: boolean, authorized: boolean, authorizationError: string|null, protocol: string|null, cipher: string|null, cert: any, error: string|null}>}
 */
function handshake(options) {
  const { host, port = 443, servername, timeoutMs = 10000, minVersion, maxVersion } = options;
  return new Promise((resolve) => {
    /** @type {import('node:tls').TLSSocket} */
    let socket;
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      try {
        socket?.destroy();
      } catch {
        /* ignore */
      }
      resolve(value);
    };

    try {
      socket = connect({
        host,
        port,
        servername: servername || host,
        rejectUnauthorized: false,
        ...(minVersion ? { minVersion } : {}),
        ...(maxVersion ? { maxVersion } : {})
      });
    } catch (error) {
      done({
        connected: false,
        authorized: false,
        authorizationError: null,
        protocol: null,
        cipher: null,
        cert: null,
        error: /** @type {any} */ (error)?.message || 'TLS connect failed'
      });
      return;
    }

    socket.setTimeout(timeoutMs, () => {
      done({
        connected: false,
        authorized: false,
        authorizationError: null,
        protocol: null,
        cipher: null,
        cert: null,
        error: 'TLS handshake timed out'
      });
    });

    socket.once('secureConnect', () => {
      const cipher = socket.getCipher();
      done({
        connected: true,
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        protocol: socket.getProtocol(),
        cipher: cipher?.name || null,
        cert: socket.getPeerCertificate(false),
        error: null
      });
    });

    socket.once('error', (error) => {
      done({
        connected: false,
        authorized: false,
        authorizationError: null,
        protocol: null,
        cipher: null,
        cert: null,
        error: error?.message || 'TLS error'
      });
    });
  });
}

/**
 * @param {{host: string, port?: number, servername?: string, timeoutMs?: number}} options
 */
export async function probeTls(options) {
  const main = await handshake(options);
  if (!main.connected) {
    return {
      ok: false,
      error: main.error,
      authorized: false,
      authorizationError: null,
      protocol: null,
      cipher: null,
      cert: {},
      daysRemaining: null,
      legacyProtocols: []
    };
  }

  const validTo = main.cert?.valid_to ? new Date(main.cert.valid_to) : null;
  const daysRemaining = validTo ? Math.round((validTo.getTime() - Date.now()) / 86400000) : null;

  /** @type {string[]} */
  const legacyProtocols = [];
  for (const version of ['TLSv1', 'TLSv1.1']) {
    const probe = await handshake({ ...options, minVersion: version, maxVersion: version });
    if (probe.connected) legacyProtocols.push(version);
  }

  return {
    ok: true,
    error: null,
    authorized: main.authorized,
    authorizationError: main.authorizationError,
    protocol: main.protocol,
    cipher: main.cipher,
    cert: {
      subject: main.cert?.subject?.CN || '',
      issuer: main.cert?.issuer?.O || main.cert?.issuer?.CN || '',
      validFrom: main.cert?.valid_from || '',
      validTo: main.cert?.valid_to || '',
      altNames: main.cert?.subjectaltname || ''
    },
    daysRemaining,
    legacyProtocols
  };
}
