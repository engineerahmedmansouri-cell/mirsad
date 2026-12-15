// Crawl: walk the site's own links, collect pages, forms and parameters.
//
// Limits that are part of the design, not settings a user can talk away:
//   - same host only, robots.txt respected, a hard page cap and depth cap
//   - GET only, never a form submission
//   - no path is invented: only links that exist on a page get visited

import { safeFetch } from '../core/http.js';
import { isPathAllowed } from '../core/robots.js';
import { resolveUrl } from '../core/urls.js';
import { cleanText, oneLine } from '../core/text.js';

/**
 * @typedef {Object} FormInput
 * @property {string} name
 * @property {string} type
 * @property {string} value
 * @property {boolean} required
 */

/**
 * @typedef {Object} FormInfo
 * @property {string} action
 * @property {string} method
 * @property {FormInput[]} inputs
 * @property {boolean} hasCsrfToken
 * @property {string} pageUrl
 */

/**
 * @typedef {Object} CrawledPage
 * @property {string} url
 * @property {string} path
 * @property {number} status
 * @property {string} title
 * @property {string[]} links
 * @property {FormInfo[]} forms
 * @property {string[]} params
 */

const CSRF_NAMES = /(csrf|xsrf|token|_token|authenticity_token|__requestverificationtoken|nonce)/i;

/**
 * @param {string} html
 * @param {string} baseUrl
 * @returns {{links: string[], forms: FormInfo[], title: string, params: string[]}}
 */
export function extractPage(html, baseUrl) {
  const source = String(html || '');
  const links = [];
  const params = new Set();

  const hrefPattern = /<a\b[^>]*href\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/gi;
  let match;
  while ((match = hrefPattern.exec(source))) {
    const raw = match[2] ?? match[3] ?? match[4] ?? '';
    const resolved = resolveUrl(raw, baseUrl);
    if (!resolved) continue;
    links.push(resolved);
    try {
      for (const [name] of new URL(resolved).searchParams.entries()) params.add(name);
    } catch {
      /* ignore */
    }
  }

  /** @type {FormInfo[]} */
  const forms = [];
  const formPattern = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  while ((match = formPattern.exec(source))) {
    const attributes = match[1] || '';
    const inner = match[2] || '';
    const attr = (name) => {
      const found = new RegExp('\\b' + name + '\\s*=\\s*("([^"]*)"|\'([^\']*)\'|([^\\s>]+))', 'i').exec(attributes);
      return found ? found[2] ?? found[3] ?? found[4] ?? '' : '';
    };
    const action = resolveUrl(attr('action') || baseUrl, baseUrl) || baseUrl;
    const method = (attr('method') || 'GET').toUpperCase();

    /** @type {FormInput[]} */
    const inputs = [];
    const inputPattern = /<(input|select|textarea)\b([^>]*)>/gi;
    let inputMatch;
    while ((inputMatch = inputPattern.exec(inner))) {
      const inputAttributes = inputMatch[2] || '';
      const nameMatch = /\bname\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(inputAttributes);
      const name = nameMatch ? nameMatch[2] ?? nameMatch[3] ?? nameMatch[4] ?? '' : '';
      if (!name) continue;
      const typeMatch = /\btype\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(inputAttributes);
      const valueMatch = /\bvalue\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(inputAttributes);
      inputs.push({
        name: cleanText(name).slice(0, 60),
        type: (typeMatch ? typeMatch[2] ?? typeMatch[3] ?? typeMatch[4] : inputMatch[1]).toLowerCase(),
        value: valueMatch ? cleanText(valueMatch[2] ?? valueMatch[3] ?? valueMatch[4]).slice(0, 120) : '',
        required: /\brequired\b/i.test(inputAttributes)
      });
      if (typeMatch === null) params.add(cleanText(name));
    }

    forms.push({
      action,
      method,
      inputs,
      hasCsrfToken: inputs.some((input) => CSRF_NAMES.test(input.name) || CSRF_NAMES.test(input.value)),
      pageUrl: baseUrl
    });
    for (const input of inputs) params.add(input.name);
  }

  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(source);
  return {
    links,
    forms,
    title: titleMatch ? oneLine(titleMatch[1]).slice(0, 120) : '',
    params: [...params]
  };
}

/**
 * @param {{
 *   origin: string,
 *   limiter: {run: <T>(task: () => Promise<T>) => Promise<T>},
 *   robots: import('../core/robots.js').RobotsPolicy,
 *   maxPages?: number,
 *   maxDepth?: number,
 *   timeoutMs?: number,
 *   fetchImpl?: typeof fetch,
 *   onProgress?: (message: string) => void
 * }} options
 * @returns {Promise<{pages: CrawledPage[], skippedByRobots: number, requests: number, truncated: boolean}>}
 */
export async function crawlSite(options) {
  const {
    origin,
    limiter,
    robots,
    maxPages = 20,
    maxDepth = 2,
    timeoutMs = 10000,
    fetchImpl,
    onProgress = () => {}
  } = options;

  const host = new URL(origin).host;
  /** @type {CrawledPage[]} */
  const pages = [];
  const visited = new Set();
  let skippedByRobots = 0;
  let requests = 0;

  /** @type {{url: string, depth: number}[]} */
  const queue = [{ url: origin + '/', depth: 0 }];
  visited.add(origin + '/');

  while (queue.length && pages.length < maxPages) {
    const current = /** @type {{url: string, depth: number}} */ (queue.shift());
    let path = '/';
    try {
      const parsed = new URL(current.url);
      path = parsed.pathname + parsed.search;
    } catch {
      continue;
    }
    if (!isPathAllowed(robots, path).allowed) {
      skippedByRobots += 1;
      continue;
    }

    onProgress('زحف: ' + path);
    requests += 1;
    let response;
    try {
      response = await limiter.run(() =>
        safeFetch(current.url, { timeoutMs, maxBytes: 512 * 1024, fetchImpl })
      );
    } catch {
      continue;
    }
    if (!String(response.headers['content-type'] || '').includes('html')) continue;

    const extracted = extractPage(response.body || '', current.url);
    pages.push({
      url: current.url,
      path,
      status: response.status,
      title: extracted.title,
      links: extracted.links,
      forms: extracted.forms,
      params: extracted.params
    });

    if (current.depth >= maxDepth) continue;
    for (const link of extracted.links) {
      let parsed;
      try {
        parsed = new URL(link);
      } catch {
        continue;
      }
      if (parsed.host !== host) continue;
      if (!/^https?:$/.test(parsed.protocol)) continue;
      parsed.hash = '';
      const normalised = parsed.toString();
      if (visited.has(normalised)) continue;
      // Skip asset-looking URLs: the crawl is about pages and forms.
      if (/\.(png|jpe?g|gif|svg|webp|ico|css|js|woff2?|ttf|pdf|zip)$/i.test(parsed.pathname)) continue;
      visited.add(normalised);
      if (visited.size > maxPages * 8) continue;
      queue.push({ url: normalised, depth: current.depth + 1 });
    }
  }

  return { pages, skippedByRobots, requests, truncated: queue.length > 0 };
}
