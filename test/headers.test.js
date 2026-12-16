import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeHeaders, extractMetaCsp, parseCsp, splitPolicies, analyzeHttpsRedirect } from '../src/analyze/headers.js';
import { catalog } from '../src/content/index.js';

/** @param {any[]} findings @param {string} id */
const has = (findings, id) => findings.some((finding) => finding.id === id);

test('CSP parser keeps directives and their values', () => {
  const parsed = parseCsp("default-src 'self'; script-src 'self' https://cdn.example; object-src 'none'");
  assert.deepEqual(parsed.get('script-src'), ["'self'", 'https://cdn.example']);
  assert.deepEqual(parsed.get('object-src'), ["'none'"]);
});

test('a page with no headers reports the whole set, and every id exists in the catalog', () => {
  const findings = analyzeHeaders({});
  const ids = findings.map((finding) => finding.id);
  assert.ok(ids.includes('headers.csp.missing'));
  assert.ok(ids.includes('headers.hsts.missing'));
  assert.ok(ids.includes('headers.frame.missing'));
  for (const id of ids) {
    assert.ok(catalog[id], 'missing catalog entry for ' + id);
  }
});

test("'unsafe-inline' and a wildcard are both reported", () => {
  const findings = analyzeHeaders({
    'content-security-policy': "default-src 'self'; script-src 'unsafe-inline' *"
  });
  assert.ok(has(findings, 'headers.csp.unsafe-inline'));
  assert.ok(has(findings, 'headers.csp.wildcard'));
});

test('a hardened header set produces no high severity findings', () => {
  const findings = analyzeHeaders({
    'content-security-policy':
      "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests",
    'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=()',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
    'x-frame-options': 'DENY'
  });
  assert.deepEqual(findings, []);
});

test('report-only CSP is reported as report-only, not as missing', () => {
  const findings = analyzeHeaders({ 'content-security-policy-report-only': "default-src 'self'" });
  assert.ok(has(findings, 'headers.csp.report-only'));
  assert.ok(!has(findings, 'headers.csp.missing'));
});

test('short HSTS max-age carries the day count for the message', () => {
  const findings = analyzeHeaders({ 'strict-transport-security': 'max-age=86400' });
  const short = findings.find((finding) => finding.id === 'headers.hsts.max-age-short');
  assert.ok(short);
  assert.equal(short.params.days, 1);
});

test('multiple CSP headers are analysed as separate policies', () => {
  const policies = splitPolicies("default-src 'self', script-src 'none'");
  assert.equal(policies.length, 2);
});

test('HTTP without a redirect to HTTPS is reported', () => {
  const findings = analyzeHttpsRedirect({ httpStatus: 200, httpLocation: '', error: null });
  assert.ok(has(findings, 'headers.https.redirect-missing'));

  const fine = analyzeHttpsRedirect({ httpStatus: 301, httpLocation: 'https://example.com/', error: null });
  assert.deepEqual(fine, []);
});

test('the plain-HTTP check passes when the first hop is a 301 to https', () => {
  // This is what safeFetch hands over for a site that redirects: the first
  // response is the 301, the final one is a 200 over https.
  const findings = analyzeHttpsRedirect({ httpStatus: 301, httpLocation: 'https://example.com/', error: null });
  assert.deepEqual(findings, []);
});

test('a site that answers 200 on plain HTTP is reported', () => {
  const findings = analyzeHttpsRedirect({ httpStatus: 200, httpLocation: '', error: null });
  assert.ok(has(findings, 'headers.https.redirect-missing'));
});

test('COOP and CORP are not part of the default header set', () => {
  const findings = analyzeHeaders({});
  const ids = findings.map((finding) => finding.id);
  assert.ok(!ids.includes('headers.coop.missing'));
  assert.ok(!ids.includes('headers.corp.missing'));
});

// ---- a CSP that ships in a <meta> tag ---------------------------------------
//
// Found on our own sites: three of them send the policy inside the HTML, not as
// a response header. Reporting "no CSP" there is a false positive, and skipping
// the directive checks is a false negative.

const META = (policy) =>
  '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="' + policy + '"></head><body>x</body></html>';

test('the meta CSP is found in the page, whatever the attribute order', () => {
  const one = extractMetaCsp('<meta content="default-src \'self\'" http-equiv="content-security-policy">');
  assert.deepEqual(one.policies, ["default-src 'self'"]);
  const none = extractMetaCsp('<meta name="viewport" content="width=device-width">');
  assert.equal(none, null);
});

test('a CSP in a meta tag is reported as meta-only, never as missing', () => {
  const html = META("default-src 'none'; script-src 'sha256-abc='; base-uri 'none'; form-action 'none'");
  const findings = analyzeHeaders({}, { html });
  const ids = findings.map((finding) => finding.id);
  assert.ok(ids.includes('headers.csp.meta-only'));
  assert.ok(!ids.includes('headers.csp.missing'));
  assert.equal(catalog['headers.csp.meta-only'].severity, 'medium');
});

test('the directive checks run on the meta policy too', () => {
  const loose = analyzeHeaders({}, { html: META("default-src 'self'; script-src 'unsafe-inline'") });
  assert.ok(has(loose, 'headers.csp.unsafe-inline'));

  // The camp page shape: a meta policy that says nothing about scripts.
  const silent = analyzeHeaders({}, { html: META("base-uri 'none'; form-action 'none'; object-src 'none'") });
  assert.ok(has(silent, 'headers.csp.no-script-directive'));
  assert.ok(!has(silent, 'headers.csp.missing'));
});

test('a meta policy cannot set frame-ancestors, so framing stays reported', () => {
  const findings = analyzeHeaders({}, { html: META("default-src 'self'; frame-ancestors 'none'") });
  assert.ok(has(findings, 'headers.frame.missing'));
  assert.ok(!has(findings, 'headers.csp.no-frame-ancestors'), 'the rule is about headers only');
});

test('a real header policy wins over a meta tag', () => {
  const findings = analyzeHeaders(
    { 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" },
    { html: META("default-src 'self'") }
  );
  assert.ok(!has(findings, 'headers.csp.meta-only'));
  assert.ok(!has(findings, 'headers.csp.missing'));
});

test('a meta report-only policy is reported as report-only', () => {
  const html =
    '<meta http-equiv="Content-Security-Policy-Report-Only" content="default-src \'self\'">';
  const findings = analyzeHeaders({}, { html });
  assert.ok(has(findings, 'headers.csp.report-only'));
  assert.ok(!has(findings, 'headers.csp.missing'));
});

test('no CSP anywhere is still missing', () => {
  const findings = analyzeHeaders({}, { html: '<!doctype html><html><head><title>t</title></head></html>' });
  assert.ok(has(findings, 'headers.csp.missing'));
  assert.ok(!has(findings, 'headers.csp.meta-only'));
});
