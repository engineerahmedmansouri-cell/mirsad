// The CVE library: curated entries matched against detected versions.
//
// This is not a vulnerability database and does not pretend to be one. It is a
// short, reviewed list of CVEs that hit the technologies a small site actually
// runs, with the version ranges taken from NVD (or, where NVD does not carry
// them, from the vendor's own advisory, and the entry says which).
//
// Adding to it: put the CVE id and the Arabic text in cve/watchlist.json, then
// run node scripts/sync-cve.mjs. Nothing else. The ranges come from the source,
// not from a person typing them.

import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { matchesAnyRange } from './version.js';
import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';

export const LIBRARY_PATH = fileURLToPath(new URL('../../cve/library.json', import.meta.url));

/**
 * @typedef {Object} CveEntry
 * @property {string} id
 * @property {string} technology
 * @property {string} product
 * @property {string} title_ar
 * @property {string} explain_ar
 * @property {string} risk_ar
 * @property {string} fix_ar
 * @property {string} verify_ar
 * @property {number|null} cvss
 * @property {string} cvssSeverity
 * @property {boolean} kev
 * @property {string|null} published
 * @property {{gte?: string, gt?: string, lt?: string, lte?: string}[]} ranges
 * @property {string[]} references
 */

/**
 * @param {string} [path]
 * @returns {Promise<{entries: CveEntry[], generatedAt: string|null, count: number}>}
 */
export async function loadCveLibrary(path = LIBRARY_PATH) {
  try {
    const raw = await readFile(path, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      entries: Array.isArray(parsed.entries) ? parsed.entries : [],
      generatedAt: parsed.generatedAt || null,
      count: Number(parsed.count) || 0
    };
  } catch {
    return { entries: [], generatedAt: null, count: 0 };
  }
}

/**
 * CVSS score to the severity scale used everywhere else.
 * @param {number|null} score
 * @returns {import('../core/severity.js').Severity}
 */
export function severityFromCvss(score) {
  if (typeof score !== 'number' || !Number.isFinite(score)) return 'medium';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

/**
 * A catalog entry, built from the library entry so the report renders a CVE the
 * same way it renders every other finding.
 * @param {CveEntry} entry
 * @returns {any}
 */
export function cveCatalogEntry(entry) {
  const kevLine = entry.kev
    ? ' الثغرة دي موجودة في كتالوج CISA KEV، يعني اتستغلت فعلياً في هجمات حقيقية مش نظرية.'
    : '';
  const sourceLine =
    entry.rangeSource === 'vendor-advisory'
      ? ' نطاق الإصدارات مأخوذ من إعلان المزوّد.'
      : ' نطاق الإصدارات مأخوذ من NVD.';
  return {
    title: entry.title_ar,
    severity: entry.kev && severityFromCvss(entry.cvss) === 'medium' ? 'high' : severityFromCvss(entry.cvss),
    category: 'cve',
    explain: entry.explain_ar + kevLine,
    risk: entry.risk_ar,
    fix: { app: entry.fix_ar },
    verify: entry.verify_ar,
    references: Array.isArray(entry.references) ? entry.references : [],
    notes: 'CVSS ' + (entry.cvss ?? '؟') + '.' + sourceLine
  };
}

/**
 * Match detected technologies against the library.
 * @param {{technology: string, label: string, version: string|null, evidence: string}[]} detected
 * @param {CveEntry[]} entries
 * @returns {{findings: import('../core/findings.js').RawFinding[], catalog: Record<string, any>, matched: {id: string, product: string, version: string}[]}}
 */
export function matchCves(detected, entries) {
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  /** @type {Record<string, any>} */
  const catalog = {};
  /** @type {{id: string, product: string, version: string}[]} */
  const matched = [];
  const seen = new Set();

  for (const technology of detected) {
    if (!technology.version) continue;
    for (const entry of entries) {
      if (entry.technology !== technology.technology) continue;
      if (!matchesAnyRange(technology.version, entry.ranges)) continue;
      if (seen.has(entry.id)) continue;
      seen.add(entry.id);
      catalog['cve.' + entry.id] = cveCatalogEntry(entry);
      findings.push(
        finding(
          'cve.' + entry.id,
          technology.label + ' ' + technology.version + ' — ' + cleanText(technology.evidence),
          { version: technology.version, product: technology.label }
        )
      );
      matched.push({ id: entry.id, product: technology.label, version: technology.version });
    }
  }

  return { findings, catalog, matched };
}
