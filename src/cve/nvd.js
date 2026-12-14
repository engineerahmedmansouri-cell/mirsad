// Live lookups against the two official sources.
//
// Used by two things: `mirsad cve <id>` (one lookup, on demand) and the KEV
// refresh (`--cve-update`). The scanner itself never calls the network for CVE
// data: a scan should not depend on NVD being up, and it should not send the
// name of the site being scanned to a third party.

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';

export const NVD_ENDPOINT = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
export const KEV_ENDPOINT =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

export const CACHE_DIR = join(homedir(), '.cache', 'mirsad');
const KEV_CACHE = join(CACHE_DIR, 'kev.json');
const KEV_MAX_AGE_MS = 24 * 60 * 60 * 1000;

/**
 * @param {string} cveId
 * @param {{fetchImpl?: typeof fetch, timeoutMs?: number}} [options]
 * @returns {Promise<any>}
 */
export async function fetchNvdCve(cveId, options = {}) {
  const { fetchImpl = globalThis.fetch, timeoutMs = 15000 } = options;
  if (!/^CVE-\d{4}-\d{4,7}$/i.test(String(cveId || ''))) {
    throw new Error('صيغة رقم CVE غير صحيحة: ' + cveId);
  }
  const url = NVD_ENDPOINT + '?cveId=' + encodeURIComponent(cveId.toUpperCase());
  const response = await fetchImpl(url, {
    headers: { accept: 'application/json' },
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (response.status === 403 || response.status === 429) {
    throw new Error('NVD رفض الطلب (حد المعدل). استنى شوية أو استخدم NVD_API_KEY.');
  }
  if (!response.ok) throw new Error('NVD رجّع ' + response.status);
  const payload = await response.json();
  const cve = payload?.vulnerabilities?.[0]?.cve;
  if (!cve) return null;
  const english = (cve.descriptions || []).find((item) => item.lang === 'en');
  const metrics = cve.metrics || {};
  const score =
    metrics.cvssMetricV31?.[0]?.cvssData?.baseScore ??
    metrics.cvssMetricV30?.[0]?.cvssData?.baseScore ??
    metrics.cvssMetricV2?.[0]?.cvssData?.baseScore ??
    null;
  return {
    id: cve.id,
    published: cve.published,
    lastModified: cve.lastModified,
    status: cve.vulnStatus,
    description: english?.value || '',
    cvss: typeof score === 'number' ? score : null,
    references: (cve.references || []).map((reference) => reference.url).slice(0, 5)
  };
}

/**
 * Read the KEV cache, refreshing it when it is older than a day.
 * @param {{fetchImpl?: typeof fetch, force?: boolean}} [options]
 * @returns {Promise<{ids: Set<string>, fetchedAt: string|null, count: number, stale: boolean}>}
 */
export async function loadKev(options = {}) {
  const { fetchImpl = globalThis.fetch, force = false } = options;

  if (!force) {
    try {
      const cached = JSON.parse(await readFile(KEV_CACHE, 'utf8'));
      const age = Date.now() - new Date(cached.fetchedAt).getTime();
      if (Number.isFinite(age) && age < KEV_MAX_AGE_MS) {
        return { ids: new Set(cached.ids), fetchedAt: cached.fetchedAt, count: cached.ids.length, stale: false };
      }
    } catch {
      /* no usable cache */
    }
  }

  const response = await fetchImpl(KEV_ENDPOINT, {
    headers: { accept: 'application/json' },
    signal: AbortSignal.timeout(20000)
  });
  if (!response.ok) throw new Error('CISA KEV رجّع ' + response.status);
  const payload = await response.json();
  const ids = (payload.vulnerabilities || []).map((item) => item.cveID).filter(Boolean);
  const record = { fetchedAt: new Date().toISOString(), ids };
  try {
    await mkdir(dirname(KEV_CACHE), { recursive: true });
    await writeFile(KEV_CACHE, JSON.stringify(record), 'utf8');
  } catch {
    /* a cache that cannot be written is not an error */
  }
  return { ids: new Set(ids), fetchedAt: record.fetchedAt, count: ids.length, stale: false };
}
