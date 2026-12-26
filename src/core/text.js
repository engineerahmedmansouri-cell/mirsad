// Text helpers shared by the CLI, the report writer and the web page.
// Everything that came from a scanned target passes through here before it is
// printed, stored or written into HTML.

const HTML_ESCAPES = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
  '=': '&#61;'
};

/**
 * Escape a value for HTML text and attribute contexts.
 * @param {unknown} value
 * @returns {string}
 */
export function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value).replace(/[&<>"'`=]/g, (ch) => HTML_ESCAPES[ch]);
}

// C0/C1 controls, bidi overrides and zero-width characters. A hostile page can
// put these in a header value or a <title> to flip the reading order of the
// report or to hide text from a reader. We drop them instead of showing them.
const DANGEROUS_CHARS =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

/**
 * Remove control and bidi-override characters from target-derived text.
 * @param {unknown} value
 * @returns {string}
 */
export function safeHref(value) {
  // المراجع بتيجي من الموقع اللي بيتفحص، فمينفعش رابط منها يتحول لكود.
  // http و https بس، وأي حاجة تانية بتترجع # بدل ما تبقى قابلة للضغط.
  const raw = String(value ?? '').trim();
  try {
    const url = new URL(raw);
    if (url.protocol === 'http:' || url.protocol === 'https:') return raw;
  } catch {
    return '#';
  }
  return '#';
}

export function cleanText(value) {
  if (value === null || value === undefined) return '';
  return String(value).replace(DANGEROUS_CHARS, '').replace(/\r\n?/g, '\n');
}

/**
 * Collapse all whitespace into single spaces.
 * @param {unknown} value
 * @returns {string}
 */
export function oneLine(value) {
  return cleanText(value).replace(/\s+/g, ' ').trim();
}

/**
 * Shorten a string, marking that it was cut.
 * @param {unknown} value
 * @param {number} max
 * @returns {string}
 */
export function truncate(value, max = 300) {
  const text = oneLine(value);
  if (text.length <= max) return text;
  return text.slice(0, Math.max(0, max - 1)) + '…';
}

/**
 * Mask a secret so it can be shown in a report without being usable.
 * Short values keep two characters on each side, longer ones keep four.
 * @param {unknown} secret
 * @returns {string}
 */
export function maskSecret(secret) {
  const text = cleanText(secret);
  if (!text) return '';
  const keep = text.length >= 20 ? 4 : 2;
  if (text.length <= keep * 2) return '•'.repeat(8);
  return text.slice(0, keep) + '•'.repeat(8) + text.slice(-keep);
}

/**
 * Join a list of already-safe fragments into a readable line.
 * @param {string[]} parts
 * @param {string} separator
 * @returns {string}
 */
export function joinParts(parts, separator = '، ') {
  return parts.filter(Boolean).join(separator);
}
