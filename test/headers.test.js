import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeHeaders, parseCsp, splitPolicies, analyzeHttpsRedirect } from '../src/analyze/headers.js';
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
