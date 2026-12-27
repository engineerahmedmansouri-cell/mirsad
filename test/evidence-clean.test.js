import test from 'node:test';
import assert from 'node:assert/strict';
import { finding, materialize } from '../src/core/findings.js';
import { catalog } from '../src/content/index.js';

// الإيڤيدنس جاي من الصفحة اللي بتتفحص. حروف التحكم وحروف الاتجاه لازم تتشال
// قبل التقرير، وإلا الصفحة بتتحكم في شكل مخرجات التيرمنال وترتيب قراءة التقرير.

const ESC = String.fromCharCode(27);
const BIDI_OVERRIDE = String.fromCharCode(0x202e);

test('finding() strips terminal control characters from evidence', () => {
  const raw = finding('info.meta-generator', 'WordPress 6.4 ' + ESC + '[2J' + ESC + '[31mX');
  assert.equal(raw.evidence.includes(ESC), false);
  assert.ok(raw.evidence.includes('WordPress 6.4'));
});

test('finding() strips bidi overrides from evidence', () => {
  const raw = finding('info.meta-generator', 'a' + BIDI_OVERRIDE + 'b');
  assert.equal(raw.evidence.includes(BIDI_OVERRIDE), false);
});

test('materialize() cleans evidence that was built without finding()', () => {
  const raw = { id: 'info.meta-generator', evidence: 'v' + ESC + '[0m' + BIDI_OVERRIDE, params: {} };
  const full = materialize(raw, catalog);
  assert.equal(full.evidence.includes(ESC), false);
  assert.equal(full.evidence.includes(BIDI_OVERRIDE), false);
});
