// CORS analysis. Pure functions.
//
// Mirsad sends one GET with a synthetic Origin header and reads what came back.
// No credentials, no preflight with a custom method, nothing that changes state.

import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';

export const PROBE_ORIGIN = 'https://mirsad-probe.example';

/**
 * @param {Record<string, string|string[]>} headers
 * @param {{requestOrigin?: string}} [options]
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeCors(headers, options = {}) {
  const requestOrigin = options.requestOrigin || PROBE_ORIGIN;
  const contentType = String(options.contentType || '').toLowerCase();
  const path = String(options.path || '');
  // A wildcard on a plain HTML page is how the web works: any image, font or
  // script can be read by anyone, and nothing private is in it. It only becomes
  // worth a line when the response is data an API would serve.
  const looksLikeData = contentType.includes('json') || contentType.includes('xml') || /(^|\/)api(\/|$)/.test(path);
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];

  const read = (name) => {
    const value = headers[name];
    if (value === undefined) return '';
    return (Array.isArray(value) ? value.join(', ') : String(value)).trim();
  };

  const allowOrigin = read('access-control-allow-origin');
  const allowCredentials = read('access-control-allow-credentials').toLowerCase() === 'true';
  if (!allowOrigin) return findings;

  const evidence = cleanText('Access-Control-Allow-Origin: ' + allowOrigin).slice(0, 160);

  if (allowOrigin === '*') {
    if (allowCredentials) {
      findings.push(finding('cors.wildcard-credentials', evidence));
    } else if (looksLikeData) {
      findings.push(finding('cors.wildcard', evidence));
    }
    return findings;
  }

  if (allowOrigin.toLowerCase() === 'null') {
    findings.push(finding('cors.origin-null', evidence));
    return findings;
  }

  if (allowOrigin === requestOrigin) {
    findings.push(
      finding('cors.origin-reflected', evidence, { origin: requestOrigin }, allowCredentials ? 'high' : 'medium')
    );
    return findings;
  }

  // A fixed origin that is not ours is the safe case. Nothing to report.
  return findings;
}
