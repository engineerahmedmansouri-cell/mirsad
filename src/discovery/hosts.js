// Related-host discovery, passive only.
//
// Sources are public records that already exist: certificate transparency logs
// (a certificate for a subdomain is public the moment it is issued) and public
// DNS datasets. Mirsad asks those services for names, and nothing else:
//
//   - no brute force: no wordlist is ever tried against DNS
//   - no zone transfer: AXFR is never attempted
//   - no traffic to the discovered hosts unless the operator asks for it
//
// The output is an inventory, not a finding. A subdomain existing is not a
// problem; it is a thing that exists and deserves a look.

import { lookup } from 'node:dns/promises';

export const CT_ENDPOINT = 'https://crt.sh/';
export const SUBDOMAIN_ENDPOINT = 'https://api.subdomain.center/';

/**
 * @typedef {Object} RelatedSource
 * @property {string} name
 * @property {boolean} ok
 * @property {number} count
 * @property {string|null} error
 */

/**
 * @param {unknown} value
 * @returns {string}
 */
export function normalizeHostname(value) {
  return String(value || '')
    .trim()
    .toLowerCase()
    .replace(/^\*\./, '')
    .replace(/^\.+/, '')
    .replace(/\.$/, '');
}

/**
 * Is this name the domain itself or under it?
 * @param {string} host
 * @param {string} domain
 * @returns {boolean}
 */
export function isRelatedHost(host, domain) {
  const name = normalizeHostname(host);
  const apex = normalizeHostname(domain);
  if (!name || !apex) return false;
  if (name === apex) return true;
  return name.endsWith('.' + apex);
}

/**
 * Turn a crt.sh JSON payload into hostnames. A single certificate entry can
 * carry several names separated by newlines, and a wildcard entry is stored as
 * "*.example.com".
 * @param {unknown} payload
 * @param {string} domain
 * @returns {string[]}
 */
export function parseCrtSh(payload, domain) {
  const entries = Array.isArray(payload) ? payload : [];
  const found = new Set();
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue;
    const record = /** @type {Record<string, unknown>} */ (entry);
    const candidates = [];
    if (typeof record.name_value === 'string') candidates.push(...record.name_value.split(/\s+/));
    if (typeof record.common_name === 'string') candidates.push(record.common_name);
    for (const candidate of candidates) {
      const host = normalizeHostname(candidate);
      if (!host) continue;
      if (!/^[a-z0-9.-]+$/.test(host)) continue;
      if (!host.includes('.')) continue;
      if (!isRelatedHost(host, domain)) continue;
      found.add(host);
    }
  }
  return [...found].sort();
}

/**
 * subdomain.center returns a flat array of names.
 * @param {unknown} payload
 * @param {string} domain
 * @returns {string[]}
 */
export function parseSubdomainCenter(payload, domain) {
  const list = Array.isArray(payload) ? payload : [];
  const found = new Set();
  for (const item of list) {
    const host = normalizeHostname(item);
    if (!host || !host.includes('.')) continue;
    if (!/^[a-z0-9.-]+$/.test(host)) continue;
    if (!isRelatedHost(host, domain)) continue;
    found.add(host);
  }
  return [...found].sort();
}

/**
 * @param {string} url
 * @param {{fetchImpl?: typeof fetch, timeoutMs?: number}} [options]
 * @returns {Promise<unknown>}
 */
async function getJson(url, options = {}) {
  const { fetchImpl = globalThis.fetch, timeoutMs = 30000 } = options;
  const response = await fetchImpl(url, {
    headers: { accept: 'application/json', 'user-agent': 'Mirsad/1.1 (passive subdomain discovery)' },
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!response.ok) throw new Error('HTTP ' + response.status);
  return response.json();
}

/**
 * @param {string} domain
 * @param {{fetchImpl?: typeof fetch, timeoutMs?: number, maxHosts?: number, sources?: string[]}} [options]
 * @returns {Promise<{domain: string, hosts: {host: string, sources: string[]}[], sources: RelatedSource[], truncated: boolean}>}
 */
export async function discoverRelatedHosts(domain, options = {}) {
  const { fetchImpl, timeoutMs = 30000, maxHosts = 200, sources = ['crt.sh', 'subdomain.center'] } = options;
  const apex = normalizeHostname(domain);
  /** @type {Map<string, Set<string>>} */
  const byHost = new Map();
  /** @type {RelatedSource[]} */
  const sourceReports = [];

  const add = (hosts, sourceName) => {
    for (const host of hosts) {
      if (!byHost.has(host)) byHost.set(host, new Set());
      byHost.get(host).add(sourceName);
    }
  };

  if (sources.includes('crt.sh')) {
    try {
      const payload = await getJson(CT_ENDPOINT + '?q=%25.' + encodeURIComponent(apex) + '&output=json', {
        fetchImpl,
        timeoutMs
      });
      const hosts = parseCrtSh(payload, apex);
      add(hosts, 'crt.sh');
      sourceReports.push({ name: 'crt.sh (سجلات الشهادات)', ok: true, count: hosts.length, error: null });
    } catch (error) {
      sourceReports.push({
        name: 'crt.sh (سجلات الشهادات)',
        ok: false,
        count: 0,
        error: error instanceof Error ? error.message : 'فشل'
      });
    }
  }

  if (sources.includes('subdomain.center')) {
    try {
      const payload = await getJson(SUBDOMAIN_ENDPOINT + '?domain=' + encodeURIComponent(apex), {
        fetchImpl,
        timeoutMs: Math.min(timeoutMs, 15000)
      });
      const hosts = parseSubdomainCenter(payload, apex);
      add(hosts, 'subdomain.center');
      sourceReports.push({ name: 'subdomain.center (بيانات DNS عامة)', ok: true, count: hosts.length, error: null });
    } catch (error) {
      sourceReports.push({
        name: 'subdomain.center (بيانات DNS عامة)',
        ok: false,
        count: 0,
        error: error instanceof Error ? error.message : 'فشل'
      });
    }
  }

  const all = [...byHost.entries()]
    .map(([host, set]) => ({ host, sources: [...set] }))
    .sort((a, b) => a.host.localeCompare(b.host));

  return {
    domain: apex,
    hosts: all.slice(0, maxHosts),
    sources: sourceReports,
    truncated: all.length > maxHosts
  };
}

/**
 * Resolve one host without sending it any traffic.
 * @param {string} host
 * @returns {Promise<string[]>}
 */
export async function resolveHost(host) {
  try {
    const records = await lookup(host, { all: true, verbatim: true });
    return records.map((record) => record.address);
  } catch {
    return [];
  }
}

/**
 * @param {string} html
 * @returns {string}
 */
export function pageTitle(html) {
  const match = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(String(html || ''));
  if (!match) return '';
  return match[1].replace(/\s+/g, ' ').trim().slice(0, 90);
}
