import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseCrtSh,
  parseSubdomainCenter,
  normalizeHostname,
  isRelatedHost,
  pageTitle
} from '../src/discovery/hosts.js';

const CRTSH = [
  { common_name: 'www.example.com', name_value: 'www.example.com\napi.example.com' },
  { common_name: '*.example.com', name_value: '*.example.com' },
  { common_name: 'example.com', name_value: 'example.com' },
  { common_name: 'evil-example.com', name_value: 'evil-example.com' },
  { common_name: 'mail.example.com.attacker.net', name_value: 'mail.example.com.attacker.net' }
];

test('a wildcard certificate yields the bare name, never the star', () => {
  const hosts = parseCrtSh(CRTSH, 'example.com');
  assert.ok(hosts.includes('example.com'));
  assert.ok(!hosts.some((host) => host.includes('*')));
});

test('every name in a multi-name certificate is kept', () => {
  const hosts = parseCrtSh(CRTSH, 'example.com');
  assert.ok(hosts.includes('www.example.com'));
  assert.ok(hosts.includes('api.example.com'));
});

test('lookalike domains and suffixed tricks are excluded', () => {
  const hosts = parseCrtSh(CRTSH, 'example.com');
  assert.ok(!hosts.includes('evil-example.com'));
  assert.ok(!hosts.includes('mail.example.com.attacker.net'));
});

test('a name under the domain but not the domain itself is related', () => {
  assert.equal(isRelatedHost('api.example.com', 'example.com'), true);
  assert.equal(isRelatedHost('example.com', 'example.com'), true);
  assert.equal(isRelatedHost('notexample.com', 'example.com'), false);
  assert.equal(isRelatedHost('example.com.evil.net', 'example.com'), false);
});

test('a bare label is not a host', () => {
  assert.deepEqual(parseCrtSh([{ name_value: 'localhost' }], 'localhost'), []);
});

test('normalisation strips wildcard, leading dot and trailing dot', () => {
  assert.equal(normalizeHostname('*.Api.Example.COM.'), 'api.example.com');
  assert.equal(normalizeHostname('..example.com'), 'example.com');
});

test('the public DNS dataset is filtered the same way', () => {
  // A wildcard normalises to the apex, which is kept: a certificate for the
  // apex is real information. Unrelated domains are dropped.
  const hosts = parseSubdomainCenter(['a.example.com', 'b.example.com', 'other.net', '*.example.com'], 'example.com');
  assert.deepEqual(hosts, ['a.example.com', 'b.example.com', 'example.com']);
});

test('an empty or malformed payload yields nothing instead of throwing', () => {
  assert.deepEqual(parseCrtSh(null, 'example.com'), []);
  assert.deepEqual(parseCrtSh({}, 'example.com'), []);
  assert.deepEqual(parseSubdomainCenter('nope', 'example.com'), []);
});

test('page titles are read and flattened', () => {
  assert.equal(pageTitle('<html><title>  My\n  Site </title>'), 'My Site');
  assert.equal(pageTitle('<html>'), '');
});
