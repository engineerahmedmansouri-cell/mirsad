import test from 'node:test';
import assert from 'node:assert/strict';
import { parseVersion, compareVersions, satisfiesRange, matchesAnyRange } from '../src/cve/version.js';
import { detectTechnologies } from '../src/cve/detect.js';
import { matchCves, severityFromCvss } from '../src/cve/library.js';
import { loadCveLibrary } from '../src/cve/library.js';

test('versions are compared numerically, not as strings', () => {
  assert.equal(compareVersions('2.4.9', '2.4.10'), -1);
  assert.equal(compareVersions('1.20.1', '1.20.1'), 0);
  assert.equal(compareVersions('1.21.0', '1.20.1'), 1);
});

test('distribution suffixes do not break the comparison', () => {
  assert.equal(compareVersions('8.1.2-0ubuntu1', '8.1.2'), 0);
  assert.equal(compareVersions('2.4.49', '2.4.51'), -1);
});

test('a prerelease is older than its release', () => {
  assert.equal(compareVersions('3.5.0-beta.2', '3.5.0'), -1);
});

test('ranges are inclusive and exclusive as declared', () => {
  const range = { gte: '2.4.49', lt: '2.4.51' };
  assert.equal(satisfiesRange('2.4.49', range), true);
  assert.equal(satisfiesRange('2.4.50', range), true);
  assert.equal(satisfiesRange('2.4.51', range), false);
  assert.equal(satisfiesRange('2.4.48', range), false);
});

test('an unparseable version never matches', () => {
  assert.equal(satisfiesRange('unknown', { lt: '9.9.9' }), false);
  assert.equal(parseVersion(''), null);
  assert.equal(matchesAnyRange('', [{ lt: '9' }]), false);
});

test('technology detection reads the server header and asset filenames', () => {
  const detected = detectTechnologies({
    headers: { server: 'nginx/1.18.0', 'x-powered-by': 'PHP/7.3.10' },
    html: '<meta name="generator" content="WordPress 5.8.1" /><script src="/js/jquery-3.4.1.min.js"></script>'
  });
  const keys = detected.map((item) => item.technology + ':' + item.version);
  assert.ok(keys.includes('nginx:1.18.0'));
  assert.ok(keys.includes('php:7.3.10'));
  assert.ok(keys.includes('wordpress:5.8.1'));
  assert.ok(keys.includes('jquery:3.4.1'));
});

test('a hidden version yields no version, not a guess', () => {
  const detected = detectTechnologies({ headers: { server: 'nginx' }, html: '' });
  const nginx = detected.find((item) => item.technology === 'nginx');
  assert.ok(nginx);
  assert.equal(nginx.version, null);
});

test('matching a real library entry produces a finding with catalog text', async () => {
  const library = await loadCveLibrary();
  assert.ok(library.count > 0, 'the library should ship with entries');

  const result = matchCves([{ technology: 'apache-httpd', label: 'Apache HTTP Server', version: '2.4.49', evidence: 'Server header' }], library.entries);
  assert.ok(result.findings.length >= 1);
  const apache = result.findings.find((finding) => finding.id === 'cve.CVE-2021-41773');
  assert.ok(apache, 'CVE-2021-41773 should match 2.4.49');
  assert.ok(result.catalog['cve.CVE-2021-41773'].explain.length > 20);
});

test('a patched version produces no finding', async () => {
  const library = await loadCveLibrary();
  const result = matchCves([{ technology: 'apache-httpd', label: 'Apache', version: '2.4.62', evidence: 'Server header' }], library.entries);
  assert.equal(result.findings.length, 0);
});

test('CVSS maps to the severity scale used everywhere else', () => {
  assert.equal(severityFromCvss(9.8), 'critical');
  assert.equal(severityFromCvss(7.5), 'high');
  assert.equal(severityFromCvss(5), 'medium');
  assert.equal(severityFromCvss(null), 'medium');
});
