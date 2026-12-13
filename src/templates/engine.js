// The template engine.
//
// A template is data, never code: a request (GET or HEAD on one path), a set of
// matchers, and the Arabic text that explains the finding. Nothing in a
// template can choose a host, run a function, or use a regular expression.
//
// That last point is a deliberate limit. Templates are contributed by people
// outside this repository, and a regular expression from an untrusted source is
// a way to hang the scanner (ReDoS) on a page the author controls. Plain
// substrings cover the job, which is recognising the signature of a file that
// should not be public.

import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { safeFetch } from '../core/http.js';
import { isPathAllowed } from '../core/robots.js';
import { isSoftNotFound } from '../analyze/paths.js';
import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';

export const TEMPLATE_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const TEMPLATE_CATEGORIES = ['paths', 'secrets', 'headers', 'info', 'cors', 'assets', 'email', 'other'];
export const TEMPLATE_FIX_KEYS = ['nginx', 'apache', 'vercel', 'netlify', 'cloudflare', 'app'];
const ALLOWED_TOP_KEYS = new Set([
  'id',
  'title',
  'category',
  'severity',
  'request',
  'match',
  'explain',
  'risk',
  'fix',
  'verify',
  'references',
  'author'
]);

const MAX_PATH_LENGTH = 300;
const MAX_BODY_NEEDLE = 200;

/**
 * @param {unknown} value
 * @returns {string[]}
 */
function stringList(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((item) => typeof item === 'string' && item.length > 0);
}

/**
 * Validate one template object. Returns every problem, not just the first, so a
 * contributor can fix the file in one pass.
 * @param {unknown} input
 * @returns {{ok: boolean, errors: string[], template?: any}}
 */
export function validateTemplate(input) {
  /** @type {string[]} */
  const errors = [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, errors: ['القالب لازم يكون كائن JSON.'] };
  }
  const template = /** @type {Record<string, any>} */ (input);

  for (const key of Object.keys(template)) {
    if (!ALLOWED_TOP_KEYS.has(key)) errors.push('مفتاح غير معروف: ' + key);
  }

  if (typeof template.id !== 'string' || !/^template\.[a-z0-9][a-z0-9._-]{2,80}$/.test(template.id)) {
    errors.push('id لازم يبدأ بـ template. ويحتوي حروف صغيرة وأرقام ونقطة وشرطة بس.');
  }
  if (typeof template.title !== 'string' || template.title.trim().length < 5) {
    errors.push('title مطلوب (5 حروف على الأقل).');
  }
  if (!TEMPLATE_SEVERITIES.includes(template.severity)) {
    errors.push('severity لازم تكون واحدة من: ' + TEMPLATE_SEVERITIES.join(', '));
  }
  if (template.category !== undefined && !TEMPLATE_CATEGORIES.includes(template.category)) {
    errors.push('category لازم تكون واحدة من: ' + TEMPLATE_CATEGORIES.join(', '));
  }

  const request = template.request;
  if (!request || typeof request !== 'object') {
    errors.push('request مطلوب.');
  } else {
    const method = String(request.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') errors.push('method لازم تكون GET أو HEAD.');
    if (typeof request.path !== 'string') {
      errors.push('request.path مطلوب.');
    } else {
      const path = request.path;
      if (!path.startsWith('/')) errors.push('request.path لازم يبدأ بـ /.');
      if (path.includes('..')) errors.push('request.path ممنوع يحتوي على ...');
      if (/^[a-z]+:\/\//i.test(path)) errors.push('request.path ممنوع يكون رابط كامل.');
      if (path.length > MAX_PATH_LENGTH) errors.push('request.path طويل جداً.');
      if (/[\s\u0000-\u001F]/.test(path)) errors.push('request.path فيه مسافة أو حرف تحكم.');
    }
    if (request.maxBytes !== undefined) {
      const maxBytes = Number(request.maxBytes);
      if (!Number.isFinite(maxBytes) || maxBytes < 1 || maxBytes > 128 * 1024) {
        errors.push('request.maxBytes لازم يكون بين 1 و 131072.');
      }
    }
  }

  const match = template.match;
  const ALLOWED_MATCH_KEYS = new Set(['status', 'bodyContains', 'bodyNotContains', 'contentTypeContains']);
  if (match && typeof match === 'object') {
    for (const key of Object.keys(match)) {
      if (!ALLOWED_MATCH_KEYS.has(key)) {
        errors.push('match.' + key + ' غير مدعوم. الشروط المتاحة: ' + [...ALLOWED_MATCH_KEYS].join(', '));
      }
    }
  }
  if (!match || typeof match !== 'object') {
    errors.push('match مطلوب، وإلا القالب هيرجّع نتيجة على كل حاجة.');
  } else {
    const status = match.status;
    if (status !== undefined) {
      if (!Array.isArray(status) || !status.length || status.some((code) => !Number.isInteger(code))) {
        errors.push('match.status لازم تكون مصفوفة أرقام.');
      }
    }
    for (const key of ['bodyContains', 'bodyNotContains', 'contentTypeContains']) {
      if (match[key] !== undefined) {
        if (!Array.isArray(match[key]) || match[key].some((item) => typeof item !== 'string')) {
          errors.push('match.' + key + ' لازم تكون مصفوفة نصوص.');
        } else if (match[key].some((item) => item.length > MAX_BODY_NEEDLE)) {
          errors.push('match.' + key + ' فيها نص طويل جداً (الحد ' + MAX_BODY_NEEDLE + ' حرف).');
        }
      }
    }
    const matchersUsed = ['status', 'bodyContains', 'bodyNotContains', 'contentTypeContains'].filter(
      (key) => match[key] !== undefined
    );
    if (!matchersUsed.length) {
      errors.push('match محتاج شرط واحد على الأقل.');
    }
    if (!match.status) {
      errors.push('match.status مطلوب: القالب لازم يحدد كود الرد اللي بيعتبره إصابة.');
    }
  }

  if (typeof template.explain !== 'string' || template.explain.trim().length < 20) {
    errors.push('explain مطلوب (20 حرف على الأقل) — الفحص من غير شرح مش مفيد.');
  }
  if (template.fix !== undefined) {
    if (typeof template.fix !== 'object' || Array.isArray(template.fix)) {
      errors.push('fix لازم يكون كائن.');
    } else {
      for (const [key, value] of Object.entries(template.fix)) {
        if (!TEMPLATE_FIX_KEYS.includes(key)) errors.push('fix.' + key + ' مش منصة معروفة.');
        if (typeof value !== 'string' || !value.trim()) errors.push('fix.' + key + ' لازم يكون نص غير فاضي.');
      }
    }
  }
  if (template.references !== undefined) {
    for (const reference of stringList(template.references)) {
      if (!/^https:\/\//i.test(reference)) errors.push('المراجع لازم تكون روابط https.');
    }
  }

  return errors.length ? { ok: false, errors } : { ok: true, errors: [], template };
}

/**
 * Turn a validated template into a catalog entry, so the report can render it
 * exactly like a built-in finding.
 * @param {any} template
 * @returns {any}
 */
export function templateToCatalogEntry(template) {
  return {
    title: template.title,
    severity: template.severity,
    category: template.category || 'paths',
    explain: template.explain,
    risk: template.risk || '',
    fix: template.fix || {},
    verify: template.verify || '',
    references: stringList(template.references)
  };
}

/**
 * Load every *.json template in a directory.
 * @param {string} directory
 * @returns {Promise<{templates: any[], catalog: Record<string, any>, errors: {file: string, errors: string[]}[]}>}
 */
export async function loadTemplates(directory) {
  /** @type {any[]} */
  const templates = [];
  /** @type {Record<string, any>} */
  const catalog = {};
  /** @type {{file: string, errors: string[]}[]} */
  const errors = [];
  const seen = new Set();

  let entries = [];
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch {
    return { templates, catalog, errors };
  }

  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
    const path = join(directory, entry.name);
    let parsed;
    try {
      parsed = JSON.parse(await readFile(path, 'utf8'));
    } catch (error) {
      errors.push({ file: entry.name, errors: ['JSON غير صالح: ' + (error instanceof Error ? error.message : '')] });
      continue;
    }
    const result = validateTemplate(parsed);
    if (!result.ok) {
      errors.push({ file: entry.name, errors: result.errors });
      continue;
    }
    const template = result.template;
    if (seen.has(template.id)) {
      errors.push({ file: entry.name, errors: ['id مكرر: ' + template.id] });
      continue;
    }
    seen.add(template.id);
    templates.push(template);
    catalog[template.id] = templateToCatalogEntry(template);
  }

  return { templates, catalog, errors };
}

/**
 * @param {any} match
 * @param {{status: number, headers: Record<string, string|string[]>, body: string|null}} response
 * @returns {boolean}
 */
export function matchesResponse(match, response) {
  if (!Array.isArray(match.status) || !match.status.includes(response.status)) return false;
  const body = String(response.body || '');
  const contentType = String(response.headers['content-type'] || '').toLowerCase();

  for (const needle of stringList(match.contentTypeContains)) {
    if (!contentType.includes(needle.toLowerCase())) return false;
  }
  for (const needle of stringList(match.bodyContains)) {
    if (!body.includes(needle)) return false;
  }
  for (const needle of stringList(match.bodyNotContains)) {
    if (body.includes(needle)) return false;
  }
  return true;
}

/**
 * Run templates against one target.
 * @param {any[]} templates
 * @param {{
 *   origin: string,
 *   limiter: {run: <T>(task: () => Promise<T>) => Promise<T>},
 *   robots: import('../core/robots.js').RobotsPolicy,
 *   baseline: {status: number, body: string|null, bytes: number}|null,
 *   timeoutMs?: number,
 *   fetchImpl?: typeof fetch,
 *   onProgress?: (message: string) => void
 * }} context
 * @returns {Promise<{findings: import('../core/findings.js').RawFinding[], skippedByRobots: number, errors: string[]}>}
 */
export async function runTemplates(templates, context) {
  const { origin, limiter, robots, baseline, timeoutMs = 10000, fetchImpl, onProgress = () => {} } = context;
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  /** @type {string[]} */
  const errors = [];
  let skippedByRobots = 0;

  for (const template of templates) {
    const path = template.request.path;
    if (!isPathAllowed(robots, path).allowed) {
      skippedByRobots += 1;
      continue;
    }
    onProgress('قالب: ' + template.id);
    try {
      const response = await limiter.run(() =>
        safeFetch(origin.replace(/\/$/, '') + path, {
          method: String(template.request.method || 'GET').toUpperCase(),
          timeoutMs,
          maxBytes: Number(template.request.maxBytes) || 65536,
          fetchImpl
        })
      );
      if (isSoftNotFound({ status: response.status, body: response.body, bytes: response.bytes }, baseline)) {
        continue;
      }
      if (!matchesResponse(template.match, response)) continue;
      findings.push(
        finding(
          template.id,
          cleanText(path) + ' رجّع ' + response.status,
          { path },
          template.severity
        )
      );
    } catch (error) {
      errors.push(template.id + ': ' + (error instanceof Error ? error.message : 'فشل الطلب'));
    }
  }

  return { findings, skippedByRobots, errors };
}
