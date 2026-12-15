import test from 'node:test';
import assert from 'node:assert/strict';
import { extractPage } from '../src/crawl/crawl.js';
import { analyzeLogic } from '../src/crawl/logic.js';
import { analyzeWordPress } from '../src/analyze/wordpress.js';
import { catalog } from '../src/content/index.js';

const PAGE = `<!doctype html><html><head><title>Checkout</title></head><body>
<form method="POST" action="/cart/pay">
  <input type="hidden" name="price" value="199">
  <input type="hidden" name="role" value="customer">
  <input type="text" name="card" required>
  <button>Pay</button>
</form>
<form method="POST" action="/account/update">
  <input type="hidden" name="csrf_token" value="abc">
  <input type="hidden" name="user_id" value="42">
</form>
<a href="/admin/delete?id=7">delete</a>
<a href="/orders?order_id=1001">order</a>
<a href="/orders?order_id=1002">order</a>
</body></html>`;

test('the page extractor finds forms, inputs, links and params', () => {
  const extracted = extractPage(PAGE, 'https://example.com/cart');
  assert.equal(extracted.title, 'Checkout');
  assert.equal(extracted.forms.length, 2);
  assert.ok(extracted.forms[0].inputs.some((input) => input.name === 'price'));
  assert.equal(extracted.forms[0].hasCsrfToken, false);
  assert.equal(extracted.forms[1].hasCsrfToken, true);
  assert.ok(extracted.links.includes('https://example.com/admin/delete?id=7'));
});

test('logic map flags money, role, destructive GET and missing CSRF', () => {
  const extracted = extractPage(PAGE, 'https://example.com/cart');
  const logic = analyzeLogic([
    { url: 'https://example.com/cart', path: '/cart', status: 200, title: 'Checkout', links: extracted.links, forms: extracted.forms, params: extracted.params }
  ]);
  const ids = logic.risks.map((risk) => risk.id);
  assert.ok(ids.includes('logic.money-from-client'));
  assert.ok(ids.includes('logic.role-from-client'));
  assert.ok(ids.includes('logic.destructive-get'));
  assert.ok(ids.includes('logic.no-csrf-token'));
  assert.ok(ids.includes('logic.sequential-id'));
  for (const risk of logic.risks) {
    assert.ok(risk.questions.length >= 2, risk.id + ' should carry questions for a human');
  }
});

test('logic risks are never presented as findings with a severity', () => {
  const extracted = extractPage(PAGE, 'https://example.com/cart');
  const logic = analyzeLogic([
    { url: 'https://example.com/cart', path: '/cart', status: 200, title: '', links: extracted.links, forms: extracted.forms, params: [] }
  ]);
  for (const risk of logic.risks) {
    assert.equal(risk.severity, undefined);
  }
});

test('WordPress user enumeration through the REST API is reported', () => {
  const findings = analyzeWordPress(
    [
      { probe: { path: '/wp-json/wp/v2/users', id: 'wp.user-enumeration.json' }, status: 200, contentType: 'application/json', body: '[{"slug":"admin"},{"slug":"editor"}]' }
    ],
    { version: '6.2.0' }
  );
  const ids = findings.map((finding) => finding.id);
  assert.ok(ids.includes('wp.user-enumeration.json'));
  assert.ok(ids.includes('wp.version.detected'));
  for (const id of ids) assert.ok(catalog[id], 'missing catalog entry for ' + id);
});

test('a closed WordPress endpoint is not reported', () => {
  const findings = analyzeWordPress(
    [{ probe: { path: '/wp-json/wp/v2/users', id: 'wp.user-enumeration.json' }, status: 403, contentType: 'text/html', body: 'forbidden' }],
    { version: null }
  );
  assert.equal(findings.length, 0);
});
