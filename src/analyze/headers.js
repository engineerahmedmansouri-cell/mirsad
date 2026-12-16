// Security header analysis: CSP, HSTS, framing, sniffing, referrer, permissions.
// Pure functions. No network here, so every rule below is directly testable.

import { finding } from '../core/findings.js';
import { cleanText, oneLine } from '../core/text.js';

/**
 * Parse one CSP header value into directives.
 * @param {string} value
 * @returns {Map<string, string[]>}
 */
export function parseCsp(value) {
  /** @type {Map<string, string[]>} */
  const directives = new Map();
  for (const part of String(value || '').split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1);
    if (directives.has(name)) {
      // A repeated directive is ignored by browsers after the first one, which
      // is a common way a policy silently stops protecting anything.
      directives.get(name).push(...values);
    } else {
      directives.set(name, values);
    }
  }
  return directives;
}

/**
 * Split a header that may hold more than one policy.
 * @param {string|string[]|undefined} header
 * @returns {string[]}
 */
export function splitPolicies(header) {
  if (!header) return [];
  const raw = Array.isArray(header) ? header.join('\n') : String(header);
  // Several CSP headers arrive joined with ", ". A comma that is followed by a
  // directive name starts a new policy; a comma inside a value (a URL list) does
  // not, because a URL has a colon where a directive has a space.
  return raw
    .split(/\n|,(?=\s*[a-zA-Z-]+(?:\s|;|$))/)
    .map((part) => part.trim())
    .filter(Boolean);
}

/**
 * Read a CSP that ships inside the HTML as a <meta http-equiv> tag.
 *
 * A meta policy is real: browsers enforce it. It is also weaker than the same
 * policy in a header, which is why the caller reports it separately instead of
 * calling it missing or calling it done. What a meta policy cannot do:
 *   - set frame-ancestors (the directive is ignored there, so framing stays open);
 *   - set report-uri / report-to / sandbox;
 *   - protect any response that is not this HTML document (JS, JSON, images);
 *   - cover anything the browser loaded before it reached the tag.
 *
 * @param {string} html
 * @returns {{policies: string[], reportOnly: boolean}|null}
 */
export function extractMetaCsp(html) {
  const source = String(html || '');
  if (!source) return null;
  /** @type {string[]} */
  const policies = [];
  let reportOnly = false;
  const metaTag = /<meta\b([^>]*)>/gi;
  let match;
  while ((match = metaTag.exec(source))) {
    const attributes = match[1] || '';
    const equiv = /\bhttp-equiv\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attributes);
    if (!equiv) continue;
    const name = String(equiv[2] ?? equiv[3] ?? equiv[4] ?? '').trim().toLowerCase();
    if (name !== 'content-security-policy' && name !== 'content-security-policy-report-only') continue;
    const content = /\bcontent\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attributes);
    if (!content) continue;
    const value = String(content[2] ?? content[3] ?? content[4] ?? '').trim();
    if (!value) continue;
    if (name === 'content-security-policy-report-only') reportOnly = true;
    else policies.push(value);
  }
  if (!policies.length && !reportOnly) return null;
  return { policies, reportOnly };
}

const SCRIPT_LIKE = ['script-src', 'script-src-elem', 'default-src'];
const FRAME_LIKE = ['frame-ancestors'];

/**
 * @param {Record<string, string|string[]>} headers
 * @param {{html?: string}} [options] the page body, when the caller has it: a
 *   CSP can arrive in a <meta> tag instead of a header, and calling that
 *   "missing" is wrong.
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeHeaders(headers, options = {}) {
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  const get = (name) => {
    const value = headers[name];
    if (value === undefined) return '';
    return Array.isArray(value) ? value.join(', ') : String(value);
  };

  // ---- CSP ---------------------------------------------------------------
  const cspHeader = get('content-security-policy');
  const reportOnly = get('content-security-policy-report-only');
  const headerPolicies = splitPolicies(cspHeader);
  const meta = options.html ? extractMetaCsp(options.html) : null;

  /** @type {{policy: string, from: 'header'|'meta'}[]} */
  const policies = headerPolicies.map((policy) => ({ policy, from: 'header' }));

  if (!policies.length) {
    if (reportOnly) {
      findings.push(finding('headers.csp.report-only', oneLine(reportOnly).slice(0, 120)));
    } else if (meta && meta.reportOnly && !meta.policies.length) {
      findings.push(finding('headers.csp.report-only', 'CSP في وسم meta بوضع المراقبة فقط.'));
    } else if (meta && meta.policies.length) {
      // A meta policy is enforced, so "missing" would be false. It is still not
      // a header policy: the report says what it cannot do and keeps the
      // directive checks honest by running them on the meta text.
      findings.push(
        finding('headers.csp.meta-only', oneLine(meta.policies[0]).slice(0, 140))
      );
      for (const policy of meta.policies) policies.push({ policy, from: 'meta' });
    } else {
      findings.push(finding('headers.csp.missing', 'لا توجد ترويسة Content-Security-Policy في رد الصفحة.'));
    }
  }

  for (const { policy, from } of policies) {
    const directives = parseCsp(policy);
    const scriptValues = [];
    for (const name of SCRIPT_LIKE) {
      if (directives.has(name)) scriptValues.push(...directives.get(name));
    }
    const scriptDirectiveName = directives.has('script-src')
      ? 'script-src'
      : directives.has('default-src')
        ? 'default-src'
        : null;

    if (!scriptDirectiveName) {
      findings.push(
        finding('headers.csp.no-script-directive', policy.slice(0, 160))
      );
    }

    if (scriptValues.includes("'unsafe-inline'")) {
      findings.push(
        finding('headers.csp.unsafe-inline', scriptDirectiveName + ' ... ' + "'unsafe-inline'")
      );
    }
    if (scriptValues.includes("'unsafe-eval'")) {
      findings.push(
        finding('headers.csp.unsafe-eval', scriptDirectiveName + ' ... ' + "'unsafe-eval'")
      );
    }
    if (scriptValues.includes('*') || scriptValues.some((value) => /^https?:\*$/.test(value))) {
      findings.push(finding('headers.csp.wildcard', scriptDirectiveName + ' ' + scriptValues.join(' ')));
    }
    if (scriptValues.some((value) => /^(data|blob):$/.test(value))) {
      findings.push(finding('headers.csp.data-script', scriptDirectiveName + ' ' + scriptValues.join(' ')));
    }
    if (!directives.has('object-src') && !directives.has('default-src')) {
      findings.push(finding('headers.csp.no-object-src', 'لا يوجد object-src ولا default-src'));
    }
    if (!directives.has('base-uri')) {
      findings.push(finding('headers.csp.no-base-uri', 'لا يوجد base-uri'));
    }
    if (from === 'header' && !directives.has('frame-ancestors')) {
      findings.push(finding('headers.csp.no-frame-ancestors', 'لا يوجد frame-ancestors'));
    }
    if (directives.has('upgrade-insecure-requests') === false && policies.length === 1) {
      findings.push(finding('headers.csp.no-upgrade-insecure', 'لا يوجد upgrade-insecure-requests'));
    }
  }

  // ---- HSTS --------------------------------------------------------------
  const hsts = get('strict-transport-security');
  if (!hsts) {
    findings.push(finding('headers.hsts.missing', 'لا توجد ترويسة Strict-Transport-Security.'));
  } else {
    const maxAgeMatch = /max-age\s*=\s*"?(\d+)"?/i.exec(hsts);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : null;
    if (maxAge === null) {
      findings.push(finding('headers.hsts.no-max-age', hsts));
    } else if (maxAge === 0) {
      findings.push(finding('headers.hsts.disabled', hsts));
    } else if (maxAge < 15552000) {
      findings.push(finding('headers.hsts.max-age-short', hsts, { maxAge, days: Math.round(maxAge / 86400) }));
    }
    if (!/includeSubDomains/i.test(hsts)) {
      findings.push(finding('headers.hsts.no-subdomains', hsts));
    }
    if (!/preload/i.test(hsts)) {
      findings.push(finding('headers.hsts.no-preload', hsts));
    }
  }

  // ---- Framing -----------------------------------------------------------
  const xfo = get('x-frame-options');
  // Only a header policy can set frame-ancestors; browsers ignore it inside a
  // meta tag, so a meta policy must not silence the framing finding.
  const cspHasFrameAncestors = headerPolicies.some((policy) => parseCsp(policy).has('frame-ancestors'));
  if (!xfo && !cspHasFrameAncestors) {
    findings.push(finding('headers.frame.missing', 'لا X-Frame-Options ولا frame-ancestors.'));
  } else if (xfo) {
    const value = xfo.trim().toLowerCase();
    if (!['deny', 'sameorigin'].includes(value)) {
      findings.push(finding('headers.xfo.invalid', xfo));
    }
  }

  // ---- The small ones ----------------------------------------------------
  const nosniff = get('x-content-type-options');
  if (!/nosniff/i.test(nosniff)) {
    findings.push(finding('headers.nosniff.missing', nosniff || 'الترويسة غير موجودة.'));
  }

  const referrer = get('referrer-policy');
  if (!referrer) {
    findings.push(finding('headers.referrer.missing', 'لا توجد ترويسة Referrer-Policy.'));
  } else if (/unsafe-url|no-referrer-when-downgrade/i.test(referrer)) {
    findings.push(finding('headers.referrer.unsafe', referrer));
  }

  if (!get('permissions-policy') && !get('feature-policy')) {
    findings.push(finding('headers.permissions-policy.missing', 'لا توجد ترويسة Permissions-Policy.'));
  }

  return findings;
}

/**
 * Check whether plain HTTP redirects to HTTPS.
 * @param {{httpStatus?: number|null, httpLocation?: string|null, error?: string|null}} probe
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeHttpsRedirect(probe) {
  const findings = [];
  const status = probe?.httpStatus ?? null;
  const location = probe?.httpLocation || '';

  if (status === null) {
    // No plain-HTTP listener at all. That is fine; nothing to report beyond a note.
    return findings;
  }
  const redirectsToHttps = status >= 300 && status < 400 && /^https:/i.test(location);
  if (!redirectsToHttps) {
    findings.push(
      finding(
        'headers.https.redirect-missing',
        'http:// رجّع ' + status + (location ? ' إلى ' + cleanText(location).slice(0, 80) : ' بدون تحويل إلى https')
      )
    );
  }
  return findings;
}
