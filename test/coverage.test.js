import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { catalog } from '../src/content/index.js';
import { CHECK_GROUPS } from '../src/scan.js';

const DATA = JSON.parse(
  await readFile(fileURLToPath(new URL('../docs/coverage.json', import.meta.url)), 'utf8')
);

const STATUSES = ['covered', 'partial', 'not-covered', 'out-of-scope'];

test('every item has a known status and a stable id', () => {
  for (const item of DATA.items) {
    assert.match(item.id, /^[A-Z]+-[A-Z]+-\d{2}$|^MIRSAD-[A-Z]+-\d{2}$/, item.id);
    assert.ok(STATUSES.includes(item.status), item.id + ' has status ' + item.status);
    assert.ok(item.title_ar && item.title_ar.length > 5, item.id + ' needs a description');
  }
});

test('every check named in the map exists', () => {
  const known = new Set([...Object.keys(catalog), ...CHECK_GROUPS]);
  for (const item of DATA.items) {
    for (const check of item.checks || []) {
      assert.ok(known.has(check), item.id + ' points at a check that does not exist: ' + check);
    }
  }
});

test('every check in the catalog is mapped to a standard item', () => {
  const mapped = new Set();
  for (const item of DATA.items) for (const check of item.checks || []) mapped.add(check);
  for (const chapter of DATA.asvs || []) for (const check of chapter.checks || []) mapped.add(check);

  const unmapped = Object.keys(catalog).filter((id) => !mapped.has(id));
  assert.deepEqual(unmapped, [], 'checks with no standard mapping: ' + unmapped.join(', '));
});

test('anything marked covered or partial names the checks that cover it', () => {
  for (const item of DATA.items) {
    if (item.status === 'covered' || item.status === 'partial') {
      assert.ok((item.checks || []).length > 0, item.id + ' claims coverage with no check');
    }
  }
});

test('anything excluded says why, in words', () => {
  for (const item of DATA.items) {
    if (item.status === 'out-of-scope' || item.status === 'not-covered') {
      assert.ok(item.reason && item.reason.length > 15, item.id + ' is excluded without a reason');
    }
  }
});

test('no test that needs a session or a payload is marked as covered', () => {
  // These are the ones a read-only tool must never claim. If one of them ever
  // flips to "covered", either the tool grew a destructive capability or the map
  // is lying.
  const forbidden = [
    'WSTG-ATHN-02',
    'WSTG-ATHN-03',
    'WSTG-ATHN-04',
    'WSTG-ATHZ-01',
    'WSTG-ATHZ-02',
    'WSTG-ATHZ-03',
    'WSTG-INPV-01',
    'WSTG-INPV-02',
    'WSTG-INPV-05',
    'WSTG-INPV-12',
    'WSTG-BUSL-05',
    'WSTG-BUSL-08'
  ];
  for (const id of forbidden) {
    const item = DATA.items.find((entry) => entry.id === id);
    assert.ok(item, 'the map should mention ' + id);
    assert.ok(
      ['out-of-scope', 'partial'].includes(item.status),
      id + ' must not be marked ' + item.status
    );
  }
});

test('the ASVS map covers the chapters a passive scanner can speak to', () => {
  const chapters = (DATA.asvs || []).map((chapter) => chapter.id);
  for (const expected of ['V3', 'V5', 'V7', 'V9', 'V14']) {
    assert.ok(
      chapters.some((chapter) => chapter.startsWith(expected)),
      'ASVS chapter ' + expected + ' is missing from the map'
    );
  }
});
