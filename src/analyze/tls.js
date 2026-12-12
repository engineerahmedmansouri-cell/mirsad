// TLS posture analysis. Pure function over the probe result, so the rules can
// be tested without a network.

import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';

/**
 * @typedef {Object} TlsProbe
 * @property {boolean} ok
 * @property {string|null} error
 * @property {boolean} authorized
 * @property {string|null} authorizationError
 * @property {string|null} protocol
 * @property {string|null} cipher
 * @property {{subject?: string, issuer?: string, validFrom?: string, validTo?: string, altNames?: string}} cert
 * @property {number|null} daysRemaining
 * @property {string[]} legacyProtocols
 */

/**
 * @param {TlsProbe} probe
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeTls(probe) {
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  if (!probe || !probe.ok) {
    findings.push(
      finding('tls.https.unavailable', cleanText(probe?.error || 'تعذر إنشاء اتصال TLS على المنفذ 443.'))
    );
    return findings;
  }

  if (!probe.authorized) {
    findings.push(
      finding(
        'tls.cert.untrusted',
        cleanText(probe.authorizationError || 'شهادة الموقع غير موثوقة لدى المتصفحات.')
      )
    );
  }

  const days = probe.daysRemaining;
  if (typeof days === 'number') {
    if (days < 0) {
      findings.push(
        finding('tls.cert.expired', 'انتهت الشهادة منذ ' + Math.abs(Math.round(days)) + ' يوم.', {
          days: Math.abs(Math.round(days))
        })
      );
    } else if (days <= 30) {
      findings.push(
        finding('tls.cert.expiring', 'باقي على انتهاء الشهادة ' + Math.round(days) + ' يوم.', {
          days: Math.round(days)
        }, days <= 14 ? 'high' : 'medium')
      );
    }
  }

  if (probe.protocol && /TLSv1(\.[01])?$/i.test(probe.protocol)) {
    findings.push(
      finding('tls.protocol.weak-negotiated', 'الاتفاق تم على ' + probe.protocol, { protocol: probe.protocol })
    );
  }

  if (Array.isArray(probe.legacyProtocols) && probe.legacyProtocols.length) {
    findings.push(
      finding('tls.protocol.legacy', 'السيرفر يقبل: ' + probe.legacyProtocols.join(', '), {
        protocols: probe.legacyProtocols.join(', ')
      })
    );
  }

  if (probe.cipher && /RC4|3DES|DES-CBC|NULL|EXPORT|MD5/i.test(probe.cipher)) {
    findings.push(finding('tls.cipher.weak', cleanText(probe.cipher), { cipher: cleanText(probe.cipher) }));
  }

  return findings;
}
