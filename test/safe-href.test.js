import test from 'node:test';
import assert from 'node:assert/strict';

import { safeHref } from '../src/core/text.js';

test('a reference link keeps http and https', () => {
  assert.equal(safeHref('https://nvd.nist.gov/vuln/detail/CVE-2021-41773'), 'https://nvd.nist.gov/vuln/detail/CVE-2021-41773');
  assert.equal(safeHref('http://example.com/a'), 'http://example.com/a');
});

test('a reference link from the scanned site cannot become code', () => {
  assert.equal(safeHref('javascript:alert(1)'), '#');
  assert.equal(safeHref('  javascript:alert(1)  '), '#');
  assert.equal(safeHref('data:text/html,<script>alert(1)</script>'), '#');
  assert.equal(safeHref('vbscript:msgbox(1)'), '#');
  assert.equal(safeHref('not a url'), '#');
  assert.equal(safeHref(undefined), '#');
});
