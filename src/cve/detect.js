// Technology and version detection.
//
// Everything here reads what the site already sends: the Server header, a
// generator meta tag, asset filenames, and version query strings. Nothing is
// guessed. If a version cannot be read, the component is reported without a
// version and no CVE is matched — a version guess would produce a CVE that is
// wrong, which is the one outcome this module must not have.

import { cleanText } from '../core/text.js';

/**
 * @typedef {Object} DetectedTechnology
 * @property {string} technology   stable key used by the CVE library
 * @property {string} label        human label for the report
 * @property {string|null} version
 * @property {string} evidence     where the version came from
 */

const ASSET_PATTERNS = [
  { technology: 'jquery', label: 'jQuery', re: /jquery[.-]?v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i },
  { technology: 'jquery', label: 'jQuery', re: /jquery\/(\d+\.\d+(?:\.\d+)?)\//i },
  { technology: 'bootstrap', label: 'Bootstrap', re: /bootstrap[.-]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)/i },
  { technology: 'lodash', label: 'lodash', re: /lodash[.-]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i },
  { technology: 'moment', label: 'Moment.js', re: /moment[.-]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i },
  { technology: 'angularjs', label: 'AngularJS', re: /angular[.-]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i }
];

const WORDPRESS_HINTS = [
  /\/wp-content\//i,
  /\/wp-includes\//i,
  /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress/i
];

/**
 * @param {{headers?: Record<string, string|string[]>, html?: string|null, scriptUrls?: string[], resources?: any, pluginReadmes?: {slug: string, body: string}[]}} input
 * @returns {DetectedTechnology[]}
 */
export function detectTechnologies(input = {}) {
  /** @type {DetectedTechnology[]} */
  const found = [];
  const push = (technology, label, version, evidence) => {
    const key = technology + '@' + (version || '');
    if (found.some((item) => item.technology + '@' + (item.version || '') === key)) return;
    found.push({ technology, label, version: version || null, evidence: cleanText(evidence).slice(0, 160) });
  };

  const headers = input.headers || {};
  const read = (name) => {
    const value = headers[name];
    if (value === undefined) return '';
    return (Array.isArray(value) ? value.join(' ') : String(value)).trim();
  };

  const server = read('server');
  if (/nginx/i.test(server)) {
    const version = /nginx\/(\d+\.\d+(?:\.\d+)?)/i.exec(server);
    push('nginx', 'nginx', version ? version[1] : null, 'Server: ' + server);
  }
  if (/apache/i.test(server)) {
    const version = /Apache\/(\d+\.\d+(?:\.\d+)?)/i.exec(server);
    push('apache-httpd', 'Apache HTTP Server', version ? version[1] : null, 'Server: ' + server);
  }

  const poweredBy = read('x-powered-by');
  if (/php/i.test(poweredBy)) {
    const version = /PHP\/(\d+\.\d+(?:\.\d+)?)/i.exec(poweredBy);
    push('php', 'PHP', version ? version[1] : null, 'X-Powered-By: ' + poweredBy);
  }

  const html = String(input.html || '');
  const generator = /<meta[^>]+name=["']generator["'][^>]*>/i.exec(html);
  if (generator) {
    const content = /content=["']([^"']+)["']/i.exec(generator[0]);
    if (content && /wordpress/i.test(content[1])) {
      const version = /(\d+\.\d+(?:\.\d+)?)/.exec(content[1]);
      push('wordpress', 'WordPress', version ? version[1] : null, 'meta generator: ' + content[1]);
    }
  }

  if (!found.some((item) => item.technology === 'wordpress') && WORDPRESS_HINTS.some((re) => re.test(html))) {
    // WordPress without a readable version: still useful for the map, no CVE match.
    const version = /wp-includes\/[^"']*\?ver=(\d+\.\d+(?:\.\d+)?)/i.exec(html);
    push('wordpress', 'WordPress', version ? version[1] : null, version ? '?ver= في مسار wp-includes' : 'مسارات wp-content موجودة');
  }

  /** @type {string[]} */
  const htmlAssetUrls = [];
  const assetPattern = /<(?:script|link)\b[^>]*(?:src|href)\s*=\s*("([^"]*)"|'([^']*)')/gi;
  let assetMatch;
  while ((assetMatch = assetPattern.exec(html))) {
    const value = assetMatch[2] ?? assetMatch[3] ?? '';
    if (value) htmlAssetUrls.push(value);
  }

  const urls = [
    ...(input.scriptUrls || []),
    ...htmlAssetUrls,
    ...((input.resources?.styles || []).map((style) => style.src)),
    ...((input.resources?.images || []).map((image) => image))
  ];
  for (const url of urls) {
    for (const pattern of ASSET_PATTERNS) {
      const match = pattern.re.exec(url);
      if (match) push(pattern.technology, pattern.label, match[1], url);
    }
  }

  // Inline jQuery version string, when the filename is hashed.
  const inlineJquery = /jQuery\.fn\.jquery\s*=\s*["'](\d+\.\d+(?:\.\d+)?)["']/.exec(html);
  if (inlineJquery) push('jquery', 'jQuery', inlineJquery[1], 'jQuery.fn.jquery في الصفحة');

  for (const readme of input.pluginReadmes || []) {
    const stable = /Stable tag:\s*([0-9][0-9A-Za-z.\-]*)/i.exec(readme.body || '');
    if (stable) {
      push('wordpress-plugin:' + readme.slug, 'إضافة WordPress: ' + readme.slug, stable[1], '/wp-content/plugins/' + readme.slug + '/readme.txt');
    }
  }

  return found;
}
