// HTML resource extraction and subresource analysis.
//
// This is a regular-expression scan, not a full HTML parser. That is a stated
// limit of v1: a deliberately malformed page can hide a resource from it. What
// it will not do is misread a well-formed page, and nothing here executes
// anything it finds.

import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';
import { resolveUrl, stripQuery } from '../core/urls.js';

/**
 * @typedef {Object} Resources
 * @property {{src: string, integrity: boolean, crossorigin: boolean}[]} scripts
 * @property {{src: string, integrity: boolean}[]} styles
 * @property {string[]} iframes
 * @property {string[]} forms
 * @property {string[]} images
 * @property {string[]} inlineScripts
 * @property {string|null} generator
 * @property {string[]} scriptUrls
 */

/**
 * @param {string} html
 * @param {string} baseUrl
 * @returns {Resources}
 */
export function extractResources(html, baseUrl) {
  const source = String(html || '');
  /** @type {Resources} */
  const resources = {
    scripts: [],
    styles: [],
    iframes: [],
    forms: [],
    images: [],
    inlineScripts: [],
    generator: null,
    scriptUrls: []
  };

  const attr = (attributes, name) => {
    const match = new RegExp('\\b' + name + '\\s*=\\s*("([^"]*)"|\'([^\']*)\'|([^\\s>]+))', 'i').exec(attributes);
    if (!match) return null;
    return match[2] ?? match[3] ?? match[4] ?? '';
  };

  const scriptTag = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let match;
  while ((match = scriptTag.exec(source))) {
    const attributes = match[1] || '';
    const body = match[2] || '';
    const src = attr(attributes, 'src');
    if (src) {
      const resolved = resolveUrl(src, baseUrl);
      if (resolved) {
        resources.scripts.push({
          src: resolved,
          integrity: Boolean(attr(attributes, 'integrity')),
          crossorigin: Boolean(attr(attributes, 'crossorigin'))
        });
        resources.scriptUrls.push(resolved);
      }
    } else if (body.trim()) {
      resources.inlineScripts.push(body.slice(0, 200000));
    }
  }

  const linkTag = /<link\b([^>]*)>/gi;
  while ((match = linkTag.exec(source))) {
    const attributes = match[1] || '';
    const rel = (attr(attributes, 'rel') || '').toLowerCase();
    if (!rel.includes('stylesheet')) continue;
    const href = attr(attributes, 'href');
    const resolved = href ? resolveUrl(href, baseUrl) : null;
    if (resolved) {
      resources.styles.push({ src: resolved, integrity: Boolean(attr(attributes, 'integrity')) });
    }
  }

  const iframeTag = /<iframe\b([^>]*)>/gi;
  while ((match = iframeTag.exec(source))) {
    const resolved = resolveUrl(attr(match[1] || '', 'src') || '', baseUrl);
    if (resolved) resources.iframes.push(resolved);
  }

  const formTag = /<form\b([^>]*)>/gi;
  while ((match = formTag.exec(source))) {
    const action = attr(match[1] || '', 'action');
    if (!action) continue;
    try {
      const resolved = new URL(action, baseUrl);
      resources.forms.push(resolved.toString());
    } catch {
      /* ignore a malformed action */
    }
  }

  const imgTag = /<img\b([^>]*)>/gi;
  while ((match = imgTag.exec(source))) {
    const resolved = resolveUrl(attr(match[1] || '', 'src') || '', baseUrl);
    if (resolved) resources.images.push(resolved);
  }

  const generator = /<meta\b[^>]*name\s*=\s*["']generator["'][^>]*>/i.exec(source);
  if (generator) {
    const content = attr(generator[0], 'content');
    if (content) resources.generator = cleanText(content).slice(0, 120);
  }

  return resources;
}

/**
 * @param {Resources} resources
 * @param {string} pageUrl
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeAssets(resources, pageUrl) {
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  const page = new URL(pageUrl);
  const isHttps = page.protocol === 'https:';
  const pageHost = page.host;

  if (isHttps) {
    const insecure = [
      ...resources.scripts.map((item) => item.src),
      ...resources.styles.map((item) => item.src),
      ...resources.iframes,
      ...resources.images
    ].filter((url) => url.startsWith('http://'));

    if (insecure.length) {
      findings.push(
        finding(
          'assets.mixed-content',
          insecure.slice(0, 3).map((url) => stripQuery(url)).join(' | '),
          { count: insecure.length }
        )
      );
    }

    const insecureForms = resources.forms.filter((url) => url.startsWith('http://'));
    if (insecureForms.length) {
      findings.push(
        finding('assets.form.insecure', insecureForms.slice(0, 2).map((url) => stripQuery(url)).join(' | '))
      );
    }
  }

  const crossOriginWithoutSri = resources.scripts.filter((script) => {
    try {
      return new URL(script.src).host !== pageHost && !script.integrity;
    } catch {
      return false;
    }
  });

  if (crossOriginWithoutSri.length) {
    findings.push(
      finding(
        'assets.sri.missing',
        crossOriginWithoutSri.slice(0, 3).map((script) => stripQuery(script.src)).join(' | '),
        { count: crossOriginWithoutSri.length }
      )
    );
  }

  return findings;
}
