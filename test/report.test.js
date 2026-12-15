import test from 'node:test';
import assert from 'node:assert/strict';
import { renderHtmlReport } from '../src/report/html.js';
import { renderJsonReport } from '../src/report/json.js';
import { renderSarif } from '../src/report/sarif.js';
import { renderCsv } from '../src/report/csv.js';

/** @returns {any} */
function fakeResult() {
  return {
    meta: {
      target: 'https://example.com/',
      host: 'example.com',
      finalUrl: 'https://example.com/',
      startedAt: '2026-12-15T10:00:00.000Z',
      finishedAt: '2026-12-15T10:00:10.000Z',
      durationMs: 10000,
      requests: 12,
      failedRequests: 0,
      requestsPerSecond: 4,
      version: '1.0.0'
    },
    summary: { counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 }, score: 90, grade: 'A', total: 1, tlsGrade: { grade: 'A', reasons: [] } },
    findings: [
      {
        id: 'headers.csp.missing',
        title: 'عنوان <script>alert(1)</script>',
        severity: 'high',
        category: 'headers',
        evidence: '<img src=x onerror=alert(1)>',
        explain: 'شرح',
        risk: 'خطر',
        fix: { nginx: 'add_header Content-Security-Policy "default-src \'self\'" always;' },
        verify: 'تحقق',
        references: ['https://example.com/docs']
      }
    ],
    notes: ['ملاحظة <b>مهمة</b>'],
    logic: null,
    detected: [{ label: 'nginx', version: '1.24.0', evidence: 'Server header' }]
  };
}

test('the HTML report escapes everything that came from the target', () => {
  const html = renderHtmlReport(fakeResult());
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(html.includes('&lt;script&gt;'));
  assert.ok(!html.includes('onerror=alert(1)>'));
  assert.ok(html.includes('&lt;img src&#61;x onerror&#61;alert(1)&gt;'));
  assert.ok(!html.includes('<b>مهمة</b>'));
});

test('the HTML report contains no JavaScript at all', () => {
  const html = renderHtmlReport(fakeResult());
  assert.ok(!/<script/i.test(html));
  assert.ok(!/<[^>]+\son[a-z]+\s*=/i.test(html));
  assert.ok(html.includes('dir="rtl"'));
});

test('the HTML report is self-contained', () => {
  const html = renderHtmlReport(fakeResult());
  assert.ok(!/src="http/i.test(html));
  assert.ok(!/<link[^>]+href="http/i.test(html));
});

test('the JSON report carries the scope limits', () => {
  const json = renderJsonReport(fakeResult());
  assert.equal(json.scope.readOnly, true);
  assert.ok(json.scope.notCovered.length >= 4);
  assert.equal(json.findings[0].id, 'headers.csp.missing');
});

test('the SARIF report is valid SARIF 2.1.0 with rules and results', () => {
  const sarif = renderSarif(fakeResult());
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'mirsad');
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].level, 'error');
  assert.equal(sarif.runs[0].tool.driver.rules[0].id, 'headers.csp.missing');
});

test('CSV quotes values that contain commas or quotes', () => {
  const result = fakeResult();
  result.findings[0].title = 'a, "b"';
  const csv = renderCsv(result);
  assert.ok(csv.includes('"a, ""b"""'));
  assert.equal(csv.trim().split('\n').length, 2);
});
