// The finding object.
//
// A check produces a small raw record: an id, the evidence it saw, and any
// values the text needs. The catalog (src/content/*) turns that into the full
// finding: Arabic title, what it means, the risk, the fix per stack, and how to
// verify the fix. Keeping the two apart means the wording lives in one place
// and the checks stay testable.

import { cleanText, truncate } from './text.js';
import { normalizeSeverity } from './severity.js';

/**
 * @typedef {Object} RawFinding
 * @property {string} id
 * @property {string} [evidence]
 * @property {Record<string, unknown>} [params]
 * @property {import('./severity.js').Severity} [severity]
 */

/**
 * @typedef {Object} Finding
 * @property {string} id
 * @property {string} title
 * @property {import('./severity.js').Severity} severity
 * @property {string} category
 * @property {string} evidence
 * @property {string} explain
 * @property {string} risk
 * @property {Record<string,string>} fix
 * @property {string} verify
 * @property {string[]} references
 */

/**
 * Build a raw finding.
 * @param {string} id
 * @param {string} [evidence]
 * @param {Record<string, unknown>} [params]
 * @param {import('./severity.js').Severity} [severity]
 * @returns {RawFinding}
 */
export function finding(id, evidence = '', params = {}, severity = undefined) {
  // الإيڤيدنس بييجي من الموقع اللي بيتفحص، فبيتحط هنا مرة واحدة: بنشيل حروف
  // التحكم (ANSI في التيرمنال) وحروف الاتجاه (تقلب ترتيب القراءة في التقرير).
  return { id, evidence: truncate(cleanText(evidence), 240), params, severity };
}

/**
 * Fill a template string from params. Missing keys become an empty string, so a
 * missing parameter shows up as a gap rather than as "undefined" in a report
 * someone might send to a client.
 * @param {string} template
 * @param {Record<string, unknown>} params
 * @returns {string}
 */
export function fill(template, params = {}) {
  return String(template || '').replace(/\{\{(\w+)\}\}/g, (_, key) => {
    const value = params[key];
    if (value === undefined || value === null) return '';
    return cleanText(value);
  });
}

/**
 * Turn a raw finding into the full finding the report renders.
 * @param {RawFinding} raw
 * @param {Record<string, any>} catalog
 * @returns {Finding}
 */
export function materialize(raw, catalog) {
  const entry = catalog[raw.id];
  if (!entry) {
    return {
      id: raw.id,
      title: raw.id,
      severity: normalizeSeverity(raw.severity),
      category: 'other',
      evidence: cleanText(raw.evidence || ''),
      explain: 'لا يوجد شرح مسجل لهذا الفحص في الكتالوج. هذا خطأ في الأداة نفسها وليس في الموقع.',
      risk: '',
      fix: {},
      verify: '',
      references: []
    };
  }

  /** @type {Record<string,string>} */
  const fix = {};
  for (const [stack, snippet] of Object.entries(entry.fix || {})) {
    fix[stack] = fill(/** @type {string} */ (snippet), raw.params);
  }

  return {
    id: raw.id,
    title: fill(entry.title, raw.params),
    severity: normalizeSeverity(raw.severity || entry.severity),
    category: entry.category || 'other',
    evidence: cleanText(raw.evidence || ''),
    explain: fill(entry.explain, raw.params),
    risk: fill(entry.risk, raw.params),
    fix,
    verify: fill(entry.verify, raw.params),
    references: Array.isArray(entry.references) ? entry.references : []
  };
}

/**
 * Materialise a list and drop duplicates by id + evidence, which happens when
 * the same header problem shows up on several probed URLs.
 * @param {RawFinding[]} raws
 * @param {Record<string, any>} catalog
 * @returns {Finding[]}
 */
export function materializeAll(raws, catalog) {
  const seen = new Set();
  const out = [];
  for (const raw of raws) {
    const key = raw.id + '|' + (raw.evidence || '');
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(materialize(raw, catalog));
  }
  return out;
}
