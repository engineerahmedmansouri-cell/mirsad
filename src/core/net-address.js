// Target validation and address filtering.
//
// Two jobs:
//   1. Turn whatever the operator typed into one canonical http(s) URL.
//   2. Decide whether an address belongs to a private, loopback, link-local or
//      otherwise non-public range, so a scan cannot be pointed at the operator's
//      own network or at cloud metadata endpoints by accident or on purpose.

export class TargetError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = 'TargetError';
  }
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'broadcasthost',
  'metadata',
  'metadata.google.internal',
  'instance-data'
]);

/**
 * @param {string} host
 * @returns {boolean}
 */
export function isBlockedHostname(host) {
  const name = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!name) return true;
  if (BLOCKED_HOSTNAMES.has(name)) return true;
  // Single-label names ("intranet", "router") are never public.
  if (!name.includes('.') && !name.includes(':')) return true;
  if (name.endsWith('.local') || name.endsWith('.internal') || name.endsWith('.home.arpa')) {
    return true;
  }
  return false;
}

/**
 * Parse a dotted-quad IPv4 address into four numbers, or null.
 * @param {string} value
 * @returns {number[]|null}
 */
export function parseIPv4(value) {
  const text = String(value || '').trim();
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const octets = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const number = Number(part);
    if (number > 255) return null;
    octets.push(number);
  }
  return octets;
}

/**
 * True for IPv4 addresses that are not globally routable.
 * @param {number[]} octets
 * @returns {boolean}
 */
function isNonPublicIPv4(octets) {
  const [a, b] = octets;
  if (a === 0) return true; // "this network"
  if (a === 10) return true; // RFC 1918
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local + cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a === 192 && b === 0 && octets[2] === 0) return true; // IETF protocol assignments
  if (a === 192 && b === 0 && octets[2] === 2) return true; // TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && octets[2] === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && octets[2] === 113) return true; // TEST-NET-3
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

/**
 * Expand an IPv6 address into its eight 16-bit groups, or null.
 * @param {string} value
 * @returns {number[]|null}
 */
export function parseIPv6(value) {
  let text = String(value || '').trim().toLowerCase();
  if (!text.includes(':')) return null;
  // Drop a zone index, e.g. fe80::1%eth0
  const zone = text.indexOf('%');
  if (zone !== -1) text = text.slice(0, zone);

  // A trailing dotted-quad becomes two groups.
  const lastColon = text.lastIndexOf(':');
  const tail = text.slice(lastColon + 1);
  const v4 = parseIPv4(tail);
  if (v4) {
    text =
      text.slice(0, lastColon + 1) +
      ((v4[0] << 8) | v4[1]).toString(16) +
      ':' +
      ((v4[2] << 8) | v4[3]).toString(16);
  }

  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;
  const groups = [...head, ...new Array(missing).fill('0'), ...rest];
  if (groups.length !== 8) return null;
  const numbers = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    numbers.push(parseInt(group, 16));
  }
  return numbers;
}

/**
 * True for IPv6 addresses that are not globally routable.
 * @param {number[]} groups
 * @returns {boolean}
 */
function isNonPublicIPv6(groups) {
  const [g0] = groups;
  const allZeroPrefix = groups.slice(0, 5).every((group) => group === 0);
  if (allZeroPrefix && groups[5] === 0 && groups[6] === 0) return true; // ::, ::1
  if ((g0 & 0xfe00) === 0xfc00) return true; // unique local fc00::/7
  if ((g0 & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((g0 & 0xff00) === 0xff00) return true; // multicast ff00::/8
  if (g0 === 0x0064 && groups[1] === 0xff9b) return true; // NAT64 well-known
  // IPv4-mapped ::ffff:a.b.c.d
  if (allZeroPrefix && groups[5] === 0xffff) {
    const v4 = [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff];
    return isNonPublicIPv4(v4);
  }
  if (g0 === 0x2001 && groups[1] === 0x0db8) return true; // documentation
  return false;
}

/**
 * True when an IP literal must not be scanned by default.
 * @param {string} address
 * @returns {boolean}
 */
export function isBlockedAddress(address) {
  const text = String(address || '').trim();
  if (!text) return true;
  const v4 = parseIPv4(text);
  if (v4) return isNonPublicIPv4(v4);
  const v6 = parseIPv6(text);
  if (v6) return isNonPublicIPv6(v6);
  // Not an IP literal: treat an unparseable value as blocked.
  return true;
}

/**
 * Normalise operator input into a canonical URL object.
 * @param {string} input
 * @param {{allowPrivate?: boolean}} [options]
 * @returns {{url: URL, host: string, port: number, origin: string, hostname: string, protocol: string, hadExplicitScheme: boolean, warnings: string[]}}
 */
export function normalizeTarget(input, options = {}) {
  const raw = String(input || '').trim();
  if (!raw) throw new TargetError('لم يتم تحديد هدف. مرّر عنوان الموقع مثل: mirsad scan https://example.com');

  // Reject anything with whitespace or a control character outright: it is
  // either a copy-paste accident or an attempt to smuggle a second value.
  if (/[\s\u0000-\u001F\u007F]/.test(raw)) {
    throw new TargetError('العنوان يحتوي على مسافة أو حرف تحكم، وهذا غير مسموح.');
  }

  const hadExplicitScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
  const withScheme = hadExplicitScheme ? raw : 'https://' + raw;

  let url;
  try {
    url = new URL(withScheme);
  } catch {
    throw new TargetError('العنوان غير صالح. اكتبه بالشكل: https://example.com');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new TargetError('البروتوكول ' + url.protocol + ' غير مدعوم. الفحص يدعم http و https فقط.');
  }

  const warnings = [];
  if (url.username || url.password) {
    warnings.push('تم حذف اسم المستخدم وكلمة المرور من العنوان، ولا يتم إرسالهما في أي طلب.');
    url.username = '';
    url.password = '';
  }
  if (url.port === '80' && url.protocol === 'https:') url.port = '';
  if (url.port === '443' && url.protocol === 'http:') url.port = '';

  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  url.hash = '';

  if (isBlockedHostname(hostname)) {
    if (!options.allowPrivate) {
      throw new TargetError(
        'الهدف اسم داخلي أو محلي (' + hostname + '). الفحص يمنع الشبكات الخاصة افتراضياً. لو الموقع ملكك وبتفحصه من الشبكة الداخلية استخدم --allow-private.'
      );
    }
  }

  const literalV4 = parseIPv4(hostname);
  const literalV6 = parseIPv6(hostname.replace(/^\[|\]$/g, ''));
  if ((literalV4 || literalV6) && !options.allowPrivate) {
    const bare = literalV6 ? hostname.replace(/^\[|\]$/g, '') : hostname;
    if (isBlockedAddress(bare)) {
      throw new TargetError(
        'الهدف عنوان IP داخل نطاق خاص أو محجوز (' + bare + '). الفحص يمنع ذلك افتراضياً؛ استخدم --allow-private لو كنت متأكداً أنه ملكك.'
      );
    }
  }

  return {
    url,
    host: url.host,
    hostname,
    port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
    origin: url.origin,
    protocol: url.protocol.replace(':', ''),
    hadExplicitScheme,
    warnings
  };
}
