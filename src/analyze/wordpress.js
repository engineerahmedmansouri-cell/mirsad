// WordPress-specific checks.
//
// A WordPress site has a small set of endpoints that answer questions no
// generic scanner asks: can I list your users, is XML-RPC open, does readme.html
// still advertise the version. These are all plain GETs on public URLs.

import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';

/**
 * @typedef {Object} WpProbe
 * @property {string} path
 * @property {string} id
 */

/** @type {WpProbe[]} */
export const WP_PROBES = [
  { path: '/wp-json/wp/v2/users', id: 'wp.user-enumeration.json' },
  { path: '/?author=1', id: 'wp.user-enumeration.author' },
  { path: '/readme.html', id: 'wp.readme.exposed' },
  { path: '/xmlrpc.php', id: 'wp.xmlrpc.enabled' },
  { path: '/wp-json/', id: 'wp.rest-api.open' }
];

/**
 * @param {{technology: string, version: string|null}[]} detected
 * @returns {boolean}
 */
export function looksLikeWordPress(detected) {
  return detected.some((item) => item.technology === 'wordpress');
}

/**
 * @param {{probe: WpProbe, status: number, contentType: string, body: string|null}[]} results
 * @param {{version: string|null}} context
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeWordPress(results, context = {}) {
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  if (context.version) {
    findings.push(finding('wp.version.detected', 'WordPress ' + cleanText(context.version), { version: context.version }));
  }

  for (const result of results) {
    if (!result || result.status === 0) continue;
    const body = String(result.body || '');
    const contentType = String(result.contentType || '').toLowerCase();

    if (result.probe.id === 'wp.user-enumeration.json') {
      if (result.status === 200 && contentType.includes('json') && /"slug"\s*:/.test(body)) {
        const count = (body.match(/"slug"\s*:/g) || []).length;
        findings.push(
          finding('wp.user-enumeration.json', '/wp-json/wp/v2/users رجّع ' + count + ' مستخدم', { count })
        );
      }
      continue;
    }

    if (result.probe.id === 'wp.user-enumeration.author') {
      const location = /\/author\/([a-z0-9._-]+)/i.exec(body) || /location:\s*\/author\/([a-z0-9._-]+)/i.exec(body);
      if (result.status >= 300 && result.status < 400) {
        findings.push(finding('wp.user-enumeration.author', '/?author=1 بيحوّل لصفحة كاتب', {}));
      } else if (location) {
        findings.push(finding('wp.user-enumeration.author', 'اسم المستخدم ظاهر: ' + cleanText(location[1]), {}));
      }
      continue;
    }

    if (result.probe.id === 'wp.readme.exposed') {
      if (result.status === 200 && /wordpress/i.test(body)) {
        const version = /Version\s+([0-9.]+)/i.exec(body);
        findings.push(
          finding('wp.readme.exposed', '/readme.html موجود' + (version ? ' ويذكر الإصدار ' + cleanText(version[1]) : ''), {})
        );
      }
      continue;
    }

    if (result.probe.id === 'wp.xmlrpc.enabled') {
      if (result.status === 200 || /XML-RPC server accepts POST requests only/i.test(body)) {
        findings.push(finding('wp.xmlrpc.enabled', '/xmlrpc.php بيرد على الطلبات', {}));
      }
      continue;
    }

    if (result.probe.id === 'wp.rest-api.open') {
      if (result.status === 200 && contentType.includes('json')) {
        findings.push(finding('wp.rest-api.open', '/wp-json/ متاح', {}));
      }
    }
  }

  return findings;
}
