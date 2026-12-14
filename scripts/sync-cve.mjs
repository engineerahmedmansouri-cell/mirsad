#!/usr/bin/env node
// Sync the CVE library from the official sources.
//
//   node scripts/sync-cve.mjs
//
// What it does:
//   1. Reads cve/watchlist.json (the CVE ids we care about, plus the Arabic text).
//   2. Pulls each CVE from the NVD API v2: CVSS score, severity, published date,
//      references, and the version ranges from the CPE configurations.
//   3. Pulls the CISA KEV catalog and marks the CVEs that are exploited in the wild.
//   4. Writes cve/library.json.
//
// The version ranges are derived from NVD, not typed by hand. That is the whole
// point: a hand-written range is a guess, and a guess produces a false CVE on a
// customer's site.
//
// NVD allows 5 requests per 30 seconds without an API key. Set NVD_API_KEY to
// go faster.

import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const NVD_ENDPOINT = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const KEV_ENDPOINT =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const WATCHLIST = fileURLToPath(new URL('../cve/watchlist.json', import.meta.url));
const LIBRARY = fileURLToPath(new URL('../cve/library.json', import.meta.url));

const apiKey = process.env.NVD_API_KEY || '';
const delayMs = apiKey ? 700 : 6500;

/** @param {number} ms */
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** @param {string} url */
async function getJson(url) {
  const response = await fetch(url, {
    headers: { accept: 'application/json', ...(apiKey ? { apiKey } : {}) }
  });
  if (!response.ok) throw new Error('HTTP ' + response.status + ' من ' + url);
  return response.json();
}

/**
 * Pick the worst CVSS score across v3.1, v3.0 and v2.
 * @param {any} metrics
 * @returns {{score: number|null, severity: string, vector: string|null}}
 */
function pickCvss(metrics) {
  const order = [
    ['cvssMetricV31', 3],
    ['cvssMetricV30', 3],
    ['cvssMetricV2', 2]
  ];
  let best = { score: null, severity: 'unknown', vector: null };
  for (const [key] of order) {
    const list = metrics?.[key];
    if (!Array.isArray(list) || !list.length) continue;
    for (const item of list) {
      const score = Number(item?.cvssData?.baseScore);
      if (!Number.isFinite(score)) continue;
      if (best.score === null || score > best.score) {
        best = {
          score,
          severity: String(item?.cvssData?.baseSeverity || item?.baseSeverity || '').toLowerCase() || 'unknown',
          vector: item?.cvssData?.vectorString || null
        };
      }
    }
  }
  return best;
}

/**
 * Turn the CPE configurations into simple version ranges for one product.
 * @param {any[]} configurations
 * @param {string} cpeProduct
 * @returns {{gte?: string, gt?: string, lt?: string, lte?: string}[]}
 */
function rangesFromConfigurations(configurations, cpeProduct) {
  /** @type {any[]} */
  const ranges = [];
  const seen = new Set();

  const visit = (nodes) => {
    for (const node of nodes || []) {
      for (const match of node?.cpeMatch || []) {
        const criteria = String(match?.criteria || '');
        if (!criteria.includes(':' + cpeProduct + ':')) continue;
        if (match.vulnerable === false) continue;
        /** @type {any} */
        const range = {};
        if (match.versionStartIncluding) range.gte = match.versionStartIncluding;
        if (match.versionStartExcluding) range.gt = match.versionStartExcluding;
        if (match.versionEndExcluding) range.lt = match.versionEndExcluding;
        if (match.versionEndIncluding) range.lte = match.versionEndIncluding;
        if (!range.gte && !range.gt && !range.lt && !range.lte) {
          // An exact-version CPE: "cpe:2.3:a:nginx:nginx:1.20.0:*".
          const parts = criteria.split(':');
          const version = parts[5];
          if (version && version !== '*' && version !== '-') {
            range.gte = version;
            range.lte = version;
          }
        }
        if (!Object.keys(range).length) continue;
        const key = JSON.stringify(range);
        if (seen.has(key)) continue;
        seen.add(key);
        ranges.push(range);
      }
      if (Array.isArray(node?.children)) visit(node.children);
    }
  };

  visit(configurations?.[0]?.nodes);
  return ranges;
}

async function main() {
  const watchlist = JSON.parse(await readFile(WATCHLIST, 'utf8'));
  const entries = watchlist.entries || [];
  console.log('قايمة المتابعة: ' + entries.length + ' CVE');

  let kevIds = new Set();
  try {
    const kev = await getJson(KEV_ENDPOINT);
    kevIds = new Set((kev.vulnerabilities || []).map((item) => item.cveID));
    console.log('CISA KEV: ' + kevIds.size + ' ثغرة مستغلة فعلياً');
  } catch (error) {
    console.warn('تعذر تحميل KEV: ' + error.message);
  }

  const library = [];
  for (const [index, entry] of entries.entries()) {
    process.stdout.write('[' + (index + 1) + '/' + entries.length + '] ' + entry.id + ' … ');
    let data;
    try {
      data = await getJson(NVD_ENDPOINT + '?cveId=' + encodeURIComponent(entry.id));
    } catch (error) {
      console.log('فشل: ' + error.message);
      await sleep(delayMs);
      continue;
    }

    const cve = data?.vulnerabilities?.[0]?.cve;
    if (!cve) {
      console.log('مش موجود في NVD');
      await sleep(delayMs);
      continue;
    }

    const cvss = pickCvss(cve.metrics);
    let ranges = rangesFromConfigurations(cve.configurations, entry.cpeProduct);
    if (!ranges.length && Array.isArray(entry.fallbackRanges) && entry.fallbackRanges.length) {
      // NVD records some products under a CPE that does not carry the ranges
      // (nginx and a few plugins are like this). The watchlist carries the range
      // from the vendor's own advisory, and the entry says so.
      ranges = entry.fallbackRanges;
      console.log('نطاق من إعلان المزوّد (' + entry.fallbackNote + ')');
    }
    if (!ranges.length) {
      console.log('تحذير: مفيش نطاقات إصدارات اشتقت من NVD (' + entry.cpeProduct + ')');
    }

    const references = (cve.references || [])
      .map((reference) => reference.url)
      .filter((url) => typeof url === 'string' && url.startsWith('https://'))
      .slice(0, 3);

    library.push({
      id: entry.id,
      technology: entry.technology,
      product: entry.product,
      title_ar: entry.title_ar,
      explain_ar: entry.explain_ar,
      risk_ar: entry.risk_ar,
      fix_ar: entry.fix_ar,
      verify_ar: entry.verify_ar,
      cvss: cvss.score,
      cvssSeverity: cvss.severity,
      cvssVector: cvss.vector,
      kev: kevIds.has(entry.id),
      published: cve.published || null,
      ranges,
      rangeSource: (Array.isArray(entry.fallbackRanges) && !rangesFromConfigurations(cve.configurations, entry.cpeProduct).length)
        ? 'vendor-advisory'
        : 'nvd',
      references,
      description_en: String(cve.descriptions?.find((item) => item.lang === 'en')?.value || '').slice(0, 600)
    });

    console.log(
      'تمام — CVSS ' +
        (cvss.score ?? '?') +
        '، ' +
        ranges.length +
        ' نطاق' +
        (kevIds.has(entry.id) ? '، في KEV' : '')
    );
    await sleep(delayMs);
  }

  library.sort((a, b) => a.id.localeCompare(b.id));
  const output = {
    $comment:
      'ملف مولّد. البيانات من NVD API v2 و CISA KEV. الشرح العربي مكتوب بالإيد في cve/watchlist.json. لتحديثه: node scripts/sync-cve.mjs',
    generatedAt: new Date().toISOString(),
    source: {
      nvd: NVD_ENDPOINT,
      kev: KEV_ENDPOINT
    },
    count: library.length,
    entries: library
  };

  await writeFile(LIBRARY, JSON.stringify(output, null, 2) + '\n', 'utf8');
  console.log('\nاتكتب: ' + LIBRARY + ' (' + library.length + ' مدخل)');
}

main().catch((error) => {
  console.error('توقف: ' + error.message);
  process.exitCode = 1;
});
