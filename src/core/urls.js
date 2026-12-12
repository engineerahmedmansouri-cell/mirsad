// URL helpers for anything that ends up in a report.
//
// A URL from the target can carry a token in its query string. It can also be
// extremely long, or full of characters that would flip the direction of an
// Arabic report. Everything shown to a human goes through stripQuery first.

/**
 * Keep scheme, host and path; drop query, fragment and any userinfo.
 * @param {string} value
 * @returns {string}
 */
export function stripQuery(value) {
  const text = String(value || '');
  try {
    const url = new URL(text);
    url.search = '';
    url.hash = '';
    url.username = '';
    url.password = '';
    return url.toString();
  } catch {
    const cut = text.search(/[?#]/);
    return cut === -1 ? text : text.slice(0, cut);
  }
}

/**
 * A path plus query, safe to show. Used for request paths in evidence.
 * @param {string} value
 * @param {number} max
 * @returns {string}
 */
export function shortPath(value, max = 120) {
  const text = String(value || '');
  const cut = text.length > max ? text.slice(0, max) + '…' : text;
  return cut.replace(/[\r\n\t]/g, '');
}

/**
 * Resolve a possibly relative URL against a base, returning null when the value
 * is not a usable http(s) URL.
 * @param {string} value
 * @param {string} base
 * @returns {string|null}
 */
export function resolveUrl(value, base) {
  const raw = String(value || '').trim();
  if (!raw || raw.startsWith('data:') || raw.startsWith('javascript:') || raw.startsWith('#')) return null;
  try {
    const url = new URL(raw, base);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    url.hash = '';
    return url.toString();
  } catch {
    return null;
  }
}
