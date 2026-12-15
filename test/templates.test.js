import test from 'node:test';
import assert from 'node:assert/strict';
import { validateTemplate, matchesResponse, loadTemplates } from '../src/templates/engine.js';

/** @returns {any} */
const validTemplate = () => ({
  id: 'template.example-check',
  title: 'فحص تجريبي',
  category: 'paths',
  severity: 'low',
  request: { method: 'GET', path: '/example.json' },
  match: { status: [200], bodyContains: ['"ok"'] },
  explain: 'شرح تجريبي طويل بما يكفي ليمر من التحقق.',
  fix: { nginx: 'deny all;' }
});

test('a good template passes', () => {
  const result = validateTemplate(validTemplate());
  assert.equal(result.ok, true, result.errors?.join('; '));
});

test('a path that points at another host is refused', () => {
  const template = validTemplate();
  template.request.path = 'https://evil.example/x';
  const result = validateTemplate(template);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((error) => error.includes('رابط كامل')));
});

test('path traversal in a template path is refused', () => {
  const template = validTemplate();
  template.request.path = '/../../etc/passwd';
  assert.equal(validateTemplate(template).ok, false);
});

test('a POST template is refused', () => {
  const template = validTemplate();
  template.request.method = 'POST';
  const result = validateTemplate(template);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((error) => error.includes('GET')));
});

test('a template without a matcher is refused', () => {
  const template = validTemplate();
  delete template.match;
  assert.equal(validateTemplate(template).ok, false);
});

test('a template without status is refused', () => {
  const template = validTemplate();
  template.match = { bodyContains: ['x'] };
  assert.equal(validateTemplate(template).ok, false);
});

test('a template with no explanation is refused', () => {
  const template = validTemplate();
  template.explain = 'قصير';
  assert.equal(validateTemplate(template).ok, false);
});

test('an unknown top-level key is refused', () => {
  const template = validTemplate();
  template.script = 'console.log(1)';
  assert.equal(validateTemplate(template).ok, false);
});

test('a regex matcher is not supported and is refused', () => {
  const template = validTemplate();
  template.match = { status: [200], bodyRegex: '.*' };
  assert.equal(validateTemplate(template).ok, false);
});

test('matchers require every condition to hold', () => {
  const response = { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' };
  assert.equal(matchesResponse({ status: [200], bodyContains: ['"ok"'] }, response), true);
  assert.equal(matchesResponse({ status: [200], bodyContains: ['"missing"'] }, response), false);
  assert.equal(matchesResponse({ status: [200], bodyNotContains: ['ok'] }, response), false);
  assert.equal(matchesResponse({ status: [404] }, response), false);
});

test('the bundled templates all load and validate', async () => {
  const loaded = await loadTemplates(new URL('../templates/', import.meta.url).pathname);
  assert.equal(loaded.errors.length, 0, JSON.stringify(loaded.errors));
  assert.ok(loaded.templates.length >= 5);
  for (const template of loaded.templates) {
    assert.ok(template.id.startsWith('template.'));
  }
});
