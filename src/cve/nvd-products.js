// Live NVD lookups for the components a scan detects.
//
// The curated library (library.js) answers "is this version in a list I reviewed
// by hand". This module answers the wider question: "what does the official NVD
// database know about this component and this version". It exists because a site
// running nginx 1.18.0 should see the CVEs NVD holds for nginx 1.18.0, not only
// the ones short enough to live in a repository.
//
// Three rules shape it:
//   1. Only the product and version leave the machine. The target URL, the host
//      name and anything else about the site never reach NVD.
//   2. A scan never depends on the network being up. Every answer is cached on
//      disk, a fresh cache entry is used without a request, and a failed request
//      falls back to the last cached answer with the date it was fetched.
//   3. NVD is free and rate limited: 5 requests per 30 seconds without a key,
//      50 with one. Requests are spaced, queries are capped, and duplicates are
//      answered from memory.

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, join } from 'node:path';

import { CACHE_DIR, NVD_ENDPOINT } from './nvd.js';

export const PRODUCT_CACHE = join(CACHE_DIR, 'nvd-products.json');
export const CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const MIN_INTERVAL_MS = 6000;
export const MIN_INTERVAL_WITH_KEY_MS = 700;

// CPE 2.3 names for the technologies detect.js can read a version for. A
// technology that is not here is reported by the library and never queried:
// an unmapped name would produce a keyword search, and a keyword search
// produces CVEs about other products with a similar name.
export const CPE_NAMES = {
  nginx: 'cpe:2.3:a:nginx:nginx',
  apache: 'cpe:2.3:a:apache:http_server',
  php: 'cpe:2.3:a:php:php',
  jquery: 'cpe:2.3:a:jquery:jquery',
  bootstrap: 'cpe:2.3:a:getbootstrap:bootstrap',
  lodash: 'cpe:2.3:a:lodash:lodash',
  moment: 'cpe:2.3:a:momentjs:moment',
  angularjs: 'cpe:2.3:a:angularjs:angular.js',
  wordpress: 'cpe:2.3:a:wordpress:wordpress'
};

/**
 * @param {string} technology
 * @param {string} version
 * @returns {string}
 */
export function cacheKey(technology, version) {
  return technology + '@' + version;
}

/**
 * @param {string} cpeName
 * @param {string} version
 * @returns {string}
 */
export function cpeMatch(technology, version) {
  const base = CPE_NAMES[technology];
  if (!base) return null;
  return base + ':' + version + ':*:*:*:*:*:*:*';
}

/**
 * @param {number|null} score
 * @returns {'critical'|'high'|'medium'|'low'|'info'}
 */
export function severityFromScore(score) {
  if (typeof score !== 'number' || Number.isNaN(score)) return 'info';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

/**
 * @param {any} cve a CVE object from the NVD 2.0 API
 * @returns {{id: string, score: number|null, severity: string, published: string|null, summary: string, references: string[]}}
 */
export function readCve(cve) {
  const metrics = cve.metrics || {};
  const score =
    metrics.cvssMetricV31?.[0]?.cvssData?.baseScore ??
    metrics.cvssMetricV30?.[0]?.cvssData?.baseScore ??
    metrics.cvssMetricV2?.[0]?.cvssData?.baseScore ??
    null;
  const english = (cve.descriptions || []).find((item) => item.lang === 'en');
  const references = (cve.references || []).map((reference) => reference.url).filter(Boolean);
  return {
    id: cve.id,
    score: typeof score === 'number' ? score : null,
    severity: severityFromScore(score),
    published: cve.published || null,
    summary: english?.value ? english.value.slice(0, 400) : '',
    references: references.slice(0, 4)
  };
}

/**
 * One product/version query against NVD.
 * @param {{technology: string, version: string}} component
 * @param {{fetchImpl: typeof fetch, apiKey?: string, timeoutMs?: number, resultsPerPage?: number}} options
 * @returns {Promise<{cves: any[]}>}
 */
export async function fetchProductCves(component, options) {
  const { fetchImpl, apiKey, timeoutMs = 15000, resultsPerPage = 20 } = options;
  const virtualMatchString = cpeMatch(component.technology, component.version);
  if (!virtualMatchString) throw new Error('مفيش CPE للتقنية: ' + component.technology);

  const url =
    NVD_ENDPOINT +
    '?virtualMatchString=' +
    encodeURIComponent(virtualMatchString) +
    '&resultsPerPage=' +
    resultsPerPage;

  const headers = { accept: 'application/json' };
  if (apiKey) headers.apiKey = apiKey;

  const response = await fetchImpl(url, { headers, signal: AbortSignal.timeout(timeoutMs) });
  if (response.status === 403 || response.status === 429) {
    throw new Error('NVD رفض الطلب (حد المعدل): ' + response.status);
  }
  if (!response.ok) throw new Error('NVD رجّع ' + response.status);

  const payload = await response.json();
  const cves = (payload?.vulnerabilities || [])
    .map((entry) => readCve(entry.cve))
    .filter((item) => item.id)
    .sort((a, b) => (b.score ?? -1) - (a.score ?? -1));

  return { cves: cves.slice(0, 10) };
}

/**
 * @param {string} path
 * @returns {Promise<{updatedAt: string|null, entries: Record<string, any>}|null>}
 */
export async function loadProductCache(path = PRODUCT_CACHE) {
  try {
    const parsed = JSON.parse(await readFile(path, 'utf8'));
    if (!parsed || typeof parsed !== 'object') return null;
    return { updatedAt: parsed.updatedAt || null, entries: parsed.entries || {} };
  } catch {
    return null;
  }
}

/**
 * @param {string} path
 * @param {{updatedAt: string|null, entries: Record<string, any>}} cache
 */
export async function saveProductCache(cache, path = PRODUCT_CACHE) {
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(cache, null, 2) + '\n', 'utf8');
  } catch {
    /* a read-only cache directory must not fail a scan */
  }
}

/**
 * Look up every detected component that has a readable version.
 *
 * @param {{technology: string, label?: string, version: string|null}[]} technologies
 * @param {{
 *   fetchImpl?: typeof fetch,
 *   cachePath?: string,
 *   apiKey?: string,
 *   now?: () => number,
 *   sleep?: (ms: number) => Promise<void>,
 *   ttlMs?: number,
 *   maxQueries?: number,
 *   timeoutMs?: number
 * }} [options]
 */
export async function lookupComponents(technologies, options = {}) {
  const {
    fetchImpl = globalThis.fetch,
    cachePath = PRODUCT_CACHE,
    apiKey = process.env.NVD_API_KEY || '',
    now = () => Date.now(),
    sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    ttlMs = CACHE_TTL_MS,
    maxQueries = 8,
    timeoutMs = 15000
  } = options;

  const cache = await loadProductCache(cachePath);
  const entries = cache?.entries || {};
  const items = [];
  const seen = new Set();
  let queries = 0;
  let usedLive = false;
  let usedStale = false;
  let failed = 0;

  const wanted = [];
  for (const technology of technologies || []) {
    if (!technology?.version || !CPE_NAMES[technology.technology]) continue;
    const key = cacheKey(technology.technology, technology.version);
    if (seen.has(key)) continue;
    seen.add(key);
    wanted.push({ key, technology: technology.technology, label: technology.label || technology.technology, version: technology.version });
  }

  const skipped = Math.max(0, wanted.length - maxQueries);

  for (const component of wanted.slice(0, maxQueries)) {
    const cached = entries[component.key];
    const fresh = cached && now() - new Date(cached.fetchedAt).getTime() < ttlMs;

    if (fresh) {
      items.push({ ...component, cves: cached.cves || [], source: 'cache', fetchedAt: cached.fetchedAt });
      continue;
    }

    if (queries > 0) await sleep(apiKey ? MIN_INTERVAL_WITH_KEY_MS : MIN_INTERVAL_MS);
    queries += 1;

    try {
      const result = await fetchProductCves(component, { fetchImpl, apiKey, timeoutMs });
      const fetchedAt = new Date(now()).toISOString();
      entries[component.key] = { cves: result.cves, fetchedAt };
      items.push({ ...component, cves: result.cves, source: 'live', fetchedAt });
      usedLive = true;
    } catch (error) {
      failed += 1;
      if (cached) {
        items.push({ ...component, cves: cached.cves || [], source: 'cache', fetchedAt: cached.fetchedAt, stale: true });
        usedStale = true;
      } else {
        items.push({ ...component, cves: [], source: 'unavailable', error: String(error?.message || error) });
      }
    }
  }

  if (usedLive) {
    await saveProductCache({ updatedAt: new Date(now()).toISOString(), entries }, cachePath);
  }

  const withCves = items.filter((item) => item.cves.length > 0);

  return {
    items,
    vulnerable: withCves,
    meta: {
      source: usedLive ? 'live' : items.length ? 'cache' : 'none',
      cacheDate: cache?.updatedAt || null,
      stale: usedStale,
      queries,
      failed,
      skipped,
      checked: items.length,
      cachePath
    }
  };
}
