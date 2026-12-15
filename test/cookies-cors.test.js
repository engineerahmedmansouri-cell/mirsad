import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSetCookie, analyzeCookies } from '../src/analyze/cookies.js';
import { analyzeCors, PROBE_ORIGIN } from '../src/analyze/cors.js';
import { catalog } from '../src/content/index.js';

test('cookie attributes are parsed', () => {
  const cookie = parseSetCookie('sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600');
  assert.ok(cookie);
  assert.equal(cookie.name, 'sid');
  assert.equal(cookie.secure, true);
  assert.equal(cookie.httpOnly, true);
  assert.equal(cookie.sameSite, 'lax');
  assert.equal(cookie.maxAge, 3600);
});

test('a bare cookie reports secure, httponly and samesite', () => {
  const findings = analyzeCookies(['sid=abc']);
  const ids = findings.map((finding) => finding.id);
  assert.ok(ids.includes('cookies.secure.missing'));
  assert.ok(ids.includes('cookies.httponly.missing'));
  assert.ok(ids.includes('cookies.samesite.missing'));
  for (const id of ids) assert.ok(catalog[id], 'missing catalog entry for ' + id);
});

test('SameSite=None without Secure is its own finding', () => {
  const findings = analyzeCookies(['sid=abc; SameSite=None']);
  assert.ok(findings.some((finding) => finding.id === 'cookies.samesite.none-insecure'));
});

test('a long-lived cookie is reported with the day count', () => {
  const findings = analyzeCookies(['pref=1; Secure; HttpOnly; SameSite=Lax; Max-Age=31536000']);
  const long = findings.find((finding) => finding.id === 'cookies.lifetime.long');
  assert.ok(long);
  assert.equal(long.params.days, 365);
});

test('CORS: a reflected origin with credentials is high', () => {
  const findings = analyzeCors(
    { 'access-control-allow-origin': PROBE_ORIGIN, 'access-control-allow-credentials': 'true' },
    { requestOrigin: PROBE_ORIGIN }
  );
  assert.equal(findings[0].id, 'cors.origin-reflected');
  assert.equal(findings[0].severity, 'high');
});

test('CORS: a fixed origin that is not ours is not reported', () => {
  const findings = analyzeCors(
    { 'access-control-allow-origin': 'https://example.com' },
    { requestOrigin: PROBE_ORIGIN }
  );
  assert.deepEqual(findings, []);
});

test('CORS: null origin and wildcard-with-credentials are both caught', () => {
  assert.equal(analyzeCors({ 'access-control-allow-origin': 'null' })[0].id, 'cors.origin-null');
  assert.equal(
    analyzeCors({
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true'
    })[0].id,
    'cors.wildcard-credentials'
  );
});

test('CORS: a wildcard on an HTML page is not reported, on JSON it is', () => {
  const html = analyzeCors(
    { 'access-control-allow-origin': '*', 'content-type': 'text/html' },
    { requestOrigin: PROBE_ORIGIN, contentType: 'text/html; charset=utf-8', path: '/' }
  );
  assert.deepEqual(html, []);

  const json = analyzeCors(
    { 'access-control-allow-origin': '*', 'content-type': 'application/json' },
    { requestOrigin: PROBE_ORIGIN, contentType: 'application/json', path: '/api/items' }
  );
  assert.equal(json[0].id, 'cors.wildcard');
});
