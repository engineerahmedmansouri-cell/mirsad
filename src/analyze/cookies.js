// Cookie flag analysis. Pure functions.

import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';

/**
 * @typedef {Object} ParsedCookie
 * @property {string} name
 * @property {string} value
 * @property {Record<string,string|true>} attributes
 * @property {number|null} maxAge
 * @property {Date|null} expires
 * @property {boolean} secure
 * @property {boolean} httpOnly
 * @property {string|null} sameSite
 */

/**
 * Parse one Set-Cookie header value.
 * @param {string} header
 * @returns {ParsedCookie|null}
 */
export function parseSetCookie(header) {
  const text = String(header || '').trim();
  if (!text) return null;
  const segments = text.split(';');
  const first = segments.shift() || '';
  const equals = first.indexOf('=');
  if (equals <= 0) return null;
  const name = first.slice(0, equals).trim();
  const value = first.slice(equals + 1).trim();
  if (!name) return null;

  /** @type {Record<string,string|true>} */
  const attributes = Object.create(null);
  for (const segment of segments) {
    const part = segment.trim();
    if (!part) continue;
    const index = part.indexOf('=');
    if (index === -1) attributes[part.toLowerCase()] = true;
    else attributes[part.slice(0, index).trim().toLowerCase()] = part.slice(index + 1).trim();
  }

  const maxAgeRaw = attributes['max-age'];
  const maxAge = typeof maxAgeRaw === 'string' && /^-?\d+$/.test(maxAgeRaw) ? Number(maxAgeRaw) : null;
  const expiresRaw = attributes.expires;
  const expires = typeof expiresRaw === 'string' ? new Date(expiresRaw) : null;
  const sameSiteRaw = attributes['samesite'];

  return {
    name,
    value,
    attributes,
    maxAge,
    expires: expires && !Number.isNaN(expires.getTime()) ? expires : null,
    secure: attributes.secure === true,
    httpOnly: attributes.httponly === true,
    sameSite: typeof sameSiteRaw === 'string' ? sameSiteRaw.toLowerCase() : sameSiteRaw === true ? 'set' : null
  };
}

const SIX_MONTHS = 60 * 60 * 24 * 180;

/**
 * @param {string[]} setCookieHeaders
 * @param {{now?: Date}} [options]
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeCookies(setCookieHeaders, options = {}) {
  const now = options.now || new Date();
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  const seen = new Set();

  for (const header of setCookieHeaders || []) {
    const cookie = parseSetCookie(header);
    if (!cookie) continue;
    const name = cleanText(cookie.name).slice(0, 64);
    const key = name + '|' + header;
    if (seen.has(key)) continue;
    seen.add(key);

    if (!cookie.secure) {
      findings.push(finding('cookies.secure.missing', 'الكوكي ' + name, { cookie: name }));
    }
    if (!cookie.httpOnly) {
      findings.push(finding('cookies.httponly.missing', 'الكوكي ' + name, { cookie: name }));
    }
    if (!cookie.sameSite) {
      findings.push(finding('cookies.samesite.missing', 'الكوكي ' + name, { cookie: name }));
    } else if (cookie.sameSite === 'none' && !cookie.secure) {
      findings.push(finding('cookies.samesite.none-insecure', 'الكوكي ' + name, { cookie: name }));
    }

    const lifetimeSeconds = cookie.maxAge !== null
      ? cookie.maxAge
      : cookie.expires
        ? Math.round((cookie.expires.getTime() - now.getTime()) / 1000)
        : null;

    if (lifetimeSeconds !== null && lifetimeSeconds > SIX_MONTHS) {
      const days = Math.round(lifetimeSeconds / 86400);
      findings.push(
        finding('cookies.lifetime.long', 'الكوكي ' + name + ' صالح ' + days + ' يوم', {
          cookie: name,
          days
        })
      );
    }
  }

  return findings;
}
