// DNS lookups over DNS-over-HTTPS (Cloudflare).
//
// DoH keeps the scanner to one transport, works the same in Node and in the
// browser demo, and avoids pulling in a DNS library. Nothing here is a probe:
// these are ordinary public DNS questions about the domain the operator named.

export const DEFAULT_DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';

export class DnsError extends Error {
  /**
   * @param {string} message
   * @param {{code?: string, name?: string}} [details]
   */
  constructor(message, details = {}) {
    super(message);
    this.name = 'DnsError';
    this.code = details.code || 'DNS_ERROR';
    this.queryName = details.name || '';
  }
}

/**
 * @param {string} name
 * @param {string} type
 * @param {{endpoint?: string, timeoutMs?: number, fetchImpl?: typeof fetch}} [options]
 * @returns {Promise<{name: string, type: string, records: string[], ad: boolean, status: number, truncated: boolean}>}
 */
export async function dnsQuery(name, type, options = {}) {
  const {
    endpoint = DEFAULT_DOH_ENDPOINT,
    timeoutMs = 8000,
    fetchImpl = globalThis.fetch
  } = options;

  const url = new URL(endpoint);
  url.searchParams.set('name', name);
  url.searchParams.set('type', type);
  url.searchParams.set('do', '1');

  let response;
  try {
    response = await fetchImpl(url.toString(), {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.timeout(timeoutMs)
    });
  } catch (error) {
    throw new DnsError('فشل استعلام DNS لـ ' + name, {
      code: 'DNS_NETWORK',
      name
    });
  }

  if (!response.ok) {
    throw new DnsError('خدمة DNS رجّعت حالة ' + response.status + ' لـ ' + name, {
      code: 'DNS_HTTP',
      name
    });
  }

  const payload = await response.json();
  const answers = Array.isArray(payload?.Answer) ? payload.Answer : [];
  const records = [];
  for (const answer of answers) {
    if (!answer || typeof answer.data !== 'string') continue;
    if (type === 'TXT') records.push(unquoteTxt(answer.data));
    else records.push(answer.data);
  }

  return {
    name,
    type,
    records,
    ad: payload?.AD === true,
    status: Number(payload?.Status ?? 0),
    truncated: payload?.TC === true
  };
}

/**
 * TXT records come back with each chunk quoted; a long record is split into
 * several quoted chunks that must be joined without separators.
 * @param {string} data
 * @returns {string}
 */
export function unquoteTxt(data) {
  const text = String(data || '').trim();
  if (!text.startsWith('"')) return text;
  const chunks = text.match(/"((?:[^"\\]|\\.)*)"/g) || [];
  return chunks
    .map((chunk) => chunk.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\'))
    .join('');
}

/**
 * Look up one DKIM selector.
 * @param {string} domain
 * @param {string} selector
 * @param {{fetchImpl?: typeof fetch}} [options]
 */
export async function lookupDkim(domain, selector, options = {}) {
  try {
    const result = await dnsQuery(selector + '._domainkey.' + domain, 'TXT', options);
    const joined = result.records.join(' ');
    return { selector, present: /v=DKIM1/i.test(joined), records: result.records };
  } catch {
    return { selector, present: false, records: [] };
  }
}

/**
 * Gather the whole email posture for a domain in one place.
 * @param {string} domain
 * @param {{fetchImpl?: typeof fetch, selectors?: string[]}} [options]
 */
export async function collectEmailRecords(domain, options = {}) {
  const selectors = options.selectors || [
    'default',
    'google',
    'selector1',
    'selector2',
    's1',
    's2',
    'k1',
    'mail',
    'dkim',
    'resend'
  ];

  const out = {
    domain,
    spf: { ok: false, records: [], error: null },
    dmarc: { ok: false, records: [], error: null },
    dkim: { checked: [], found: [] },
    dnssec: { signed: false, error: null }
  };

  try {
    const txt = await dnsQuery(domain, 'TXT', options);
    out.spf.records = txt.records.filter((record) => /^v=spf1\b/i.test(record));
    out.spf.ok = true;
    out.dnssec.signed = txt.ad === true;
  } catch (error) {
    out.spf.error = /** @type {Error} */ (error).message;
  }

  try {
    const dmarc = await dnsQuery('_dmarc.' + domain, 'TXT', options);
    out.dmarc.records = dmarc.records.filter((record) => /^v=DMARC1\b/i.test(record));
    out.dmarc.ok = true;
  } catch (error) {
    out.dmarc.error = /** @type {Error} */ (error).message;
  }

  const dkimResults = await Promise.all(
    selectors.map((selector) => lookupDkim(domain, selector, options))
  );
  out.dkim.checked = dkimResults.map((result) => result.selector);
  out.dkim.found = dkimResults.filter((result) => result.present).map((result) => result.selector);

  return out;
}
