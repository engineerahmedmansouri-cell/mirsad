// Active injection detection. Off by default, gated twice, and narrow on
// purpose.
//
// What it does: appends a quote and a boolean pair to query parameters that the
// site itself already uses, and reads the response for two signals — a database
// error that was not there before, and a body that changes between a true and a
// false condition.
//
// What it never does: UNION, stacked queries, time-based blind payloads,
// file reads, writes, or anything that changes data. There is no extraction
// path in this file and no way to add one through a template.

import { safeFetch } from '../core/http.js';
import { finding } from '../core/findings.js';
import { stripQuery } from '../core/urls.js';
import { cleanText } from '../core/text.js';

export const SQL_ERROR_SIGNATURES = [
  /SQL syntax.*?MySQL/i,
  /Warning.*?\bmysql_/i,
  /MySQLSyntaxErrorException/i,
  /PostgreSQL.*?ERROR/i,
  /pg_query\(\)/i,
  /SQLite3?::(?:Exception|Error)/i,
  /SQLite error/i,
  /ORA-\d{5}/i,
  /Microsoft OLE DB Provider for ODBC Drivers/i,
  /Unclosed quotation mark after the character string/i,
  /quoted string not properly terminated/i,
  /System\.Data\.SqlClient/i,
  /SQLSTATE\[\w+\]/i,
  /SequelizeDatabaseError/i,
  /PrismaClientKnownRequestError/i,
  /mysqli_sql_exception/i,
  /You have an error in your SQL syntax/i
];

/**
 * @param {string} body
 * @returns {{matched: string} | null}
 */
export function findSqlError(body) {
  const text = String(body || '');
  if (!text) return null;
  for (const signature of SQL_ERROR_SIGNATURES) {
    const match = signature.exec(text);
    if (match) return { matched: match[0].slice(0, 80) };
  }
  return null;
}

/**
 * Token-set similarity, 0 to 1. Robust to length changes and to the noise that
 * a page's cache-busting timestamps add.
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function similarity(a, b) {
  const tokens = (value) =>
    new Set(
      String(value || '')
        .toLowerCase()
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/[0-9]+/g, '0')
        .split(/\W+/)
        .filter((token) => token.length > 1)
    );
  const setA = tokens(a);
  const setB = tokens(b);
  if (!setA.size || !setB.size) return 0;
  let shared = 0;
  for (const token of setA) if (setB.has(token)) shared += 1;
  return shared / (setA.size + setB.size - shared);
}

/**
 * Decide whether a true/false pair looks like a boolean injection.
 * @param {{baseline: string, trueResponse: string, falseResponse: string}} input
 * @returns {{suspicious: boolean, baselineToTrue: number, trueToFalse: number}}
 */
export function analyzeBooleanPair(input) {
  const baselineToTrue = similarity(input.baseline, input.trueResponse);
  const trueToFalse = similarity(input.trueResponse, input.falseResponse);
  return {
    suspicious: baselineToTrue >= 0.85 && trueToFalse < 0.8 && input.trueResponse !== input.falseResponse,
    baselineToTrue: Number(baselineToTrue.toFixed(3)),
    trueToFalse: Number(trueToFalse.toFixed(3))
  };
}

/**
 * Find query parameters the site itself uses. Only links that are already on
 * the page: Mirsad does not invent endpoints.
 * @param {string} html
 * @param {string} baseUrl
 * @param {{limit?: number, maxParams?: number}} [options]
 * @returns {{url: string, param: string, value: string}[]}
 */
export function collectQueryTargets(html, baseUrl, options = {}) {
  const { limit = 3, maxParams = 2 } = options;
  const source = String(html || '');
  /** @type {Map<string, {url: string, param: string, value: string}>} */
  const seen = new Map();
  const hrefPattern = /href\s*=\s*("([^"]*)"|'([^']*)')/gi;
  let match;
  while ((match = hrefPattern.exec(source))) {
    const raw = match[2] ?? match[3] ?? '';
    if (!raw || raw.startsWith('#') || raw.startsWith('mailto:')) continue;
    let url;
    try {
      url = new URL(raw, baseUrl);
    } catch {
      continue;
    }
    if (url.origin !== new URL(baseUrl).origin) continue;
    if (!url.search || url.search.length < 3) continue;
    let added = 0;
    for (const [param, value] of url.searchParams.entries()) {
      if (added >= maxParams) break;
      if (!param || param.length > 40) continue;
      if (value.length > 60) continue;
      const key = url.pathname + '?' + param;
      if (seen.has(key)) continue;
      seen.set(key, { url: url.toString(), param, value });
      added += 1;
      if (seen.size >= limit * maxParams) break;
    }
    if (seen.size >= limit * maxParams) break;
  }
  return [...seen.values()].slice(0, limit * maxParams);
}

/**
 * @param {URL} url
 * @param {string} param
 * @param {string} value
 * @returns {string}
 */
function withParam(url, param, value) {
  const copy = new URL(url.toString());
  copy.searchParams.set(param, value);
  return copy.toString();
}

/**
 * @typedef {Object} ActiveResult
 * @property {import('../core/findings.js').RawFinding[]} findings
 * @property {number} requests
 * @property {number} parametersTested
 * @property {string[]} notes
 */

/**
 * @param {{
 *   targets: {url: string, param: string, value: string}[],
 *   limiter: {run: <T>(task: () => Promise<T>) => Promise<T>},
 *   timeoutMs?: number,
 *   fetchImpl?: typeof fetch,
 *   onProgress?: (message: string) => void
 * }} options
 * @returns {Promise<ActiveResult>}
 */
export async function runActiveChecks(options) {
  const { targets, limiter, timeoutMs = 10000, fetchImpl, onProgress = () => {} } = options;
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  /** @type {string[]} */
  const notes = [];
  let requests = 0;
  let parametersTested = 0;

  const get = async (url) => {
    requests += 1;
    return limiter.run(() => safeFetch(url, { timeoutMs, maxBytes: 512 * 1024, fetchImpl }));
  };

  for (const target of targets) {
    parametersTested += 1;
    onProgress('فحص نشط للمعامل: ' + target.param);
    const label = stripQuery(target.url) + ' (' + cleanText(target.param) + ')';

    let baseline;
    try {
      baseline = await get(target.url);
    } catch {
      continue;
    }
    if (baseline.status !== 200) continue;
    const baselineBody = baseline.body || '';

    // 1. Error-based: one quote, and only report when the error is new.
    const baselineError = findSqlError(baselineBody);
    let quoteResponse = null;
    try {
      quoteResponse = await get(withParam(new URL(target.url), target.param, target.value + "'"));
    } catch {
      quoteResponse = null;
    }
    if (quoteResponse && quoteResponse.status < 500) {
      const quotedError = findSqlError(quoteResponse.body || '');
      if (quotedError && !baselineError) {
        findings.push(
          finding('active.sqli.error', label + ' — ' + cleanText(quotedError.matched), {
            parameter: cleanText(target.param),
            signature: cleanText(quotedError.matched)
          })
        );
      }
    }

    // 2. Boolean-based: a true pair and a false pair, compared to the baseline.
    const pairs = [
      { suffix: (value) => value + ' AND 1=1', falseSuffix: (value) => value + ' AND 1=2' },
      { suffix: (value) => value + "' AND '1'='1", falseSuffix: (value) => value + "' AND '1'='2" }
    ];

    for (const pair of pairs) {
      let trueResponse;
      let falseResponse;
      try {
        trueResponse = await get(withParam(new URL(target.url), target.param, pair.suffix(target.value)));
        falseResponse = await get(withParam(new URL(target.url), target.param, pair.falseSuffix(target.value)));
      } catch {
        continue;
      }
      if (trueResponse.status !== 200 || falseResponse.status !== 200) continue;
      const verdict = analyzeBooleanPair({
        baseline: baselineBody,
        trueResponse: trueResponse.body || '',
        falseResponse: falseResponse.body || ''
      });
      if (verdict.suspicious) {
        findings.push(
          finding(
            'active.sqli.boolean',
            label + ' — تشابه ' + verdict.baselineToTrue + ' مقابل ' + verdict.trueToFalse,
            { parameter: cleanText(target.param) }
          )
        );
        break;
      }
    }
  }

  if (!targets.length) {
    notes.push('مفيش معاملات في روابط الصفحة الرئيسية، فمفيش حاجة تتفحص في الوضع النشط.');
  }

  return { findings, requests, parametersTested, notes };
}
