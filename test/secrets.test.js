import test from 'node:test';
import assert from 'node:assert/strict';
import { scanSecrets, analyzeSecrets, entropy } from '../src/analyze/secrets.js';
import { maskSecret } from '../src/core/text.js';
import { catalog } from '../src/content/index.js';

test('an AWS key is found and masked, never printed whole', () => {
  const hits = scanSecrets('const k = "AKIAIOSFODNN7EXAMPLE";', { source: 'https://example.com/app.js' });
  const aws = hits.find((hit) => hit.id === 'secrets.aws.access-key');
  assert.ok(aws);
  assert.ok(!aws.masked.includes('IOSFODNN7EXAMPLE'));
  assert.ok(aws.masked.includes('•'));
});

test('a Supabase service_role JWT is caught, an anon key is not', () => {
  const payload = Buffer.from(JSON.stringify({ role: 'service_role', iss: 'supabase' })).toString('base64url');
  const anon = Buffer.from(JSON.stringify({ role: 'anon', iss: 'supabase' })).toString('base64url');
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');

  const service = scanSecrets('token: "' + header + '.' + payload + '.signaturepart"', { generic: false });
  assert.ok(service.some((hit) => hit.id === 'secrets.supabase.service-role'));

  const anonymous = scanSecrets('token: "' + header + '.' + anon + '.signaturepart"', { generic: false });
  assert.ok(!anonymous.some((hit) => hit.id === 'secrets.supabase.service-role'));
});

test('a publishable Supabase key is named, not left as a generic mystery string', () => {
  const hits = scanSecrets('const k = "sb_publishable_abcdefghijklmnop1234";', {});
  assert.ok(hits.some((hit) => hit.id === 'secrets.supabase.publishable'));
  assert.ok(!hits.some((hit) => hit.id === 'secrets.generic.high-entropy'));
});

test('hashes and ordinary words are not reported as secrets', () => {
  const md5 = 'd41d8cd98f00b204e9800998ecf8427e';
  const sha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const hits = scanSecrets('const a = "' + md5 + '"; const b = "' + sha + '";', {});
  assert.equal(hits.length, 0);
});

test('entropy separates a random string from a word', () => {
  assert.ok(entropy('aB3xK9mQ2pL7vR4tZ8nW') > entropy('aaaaaaaaaaaaaaaaaaaa'));
});

test('every secret finding has catalog text', () => {
  const hits = scanSecrets('AKIAIOSFODNN7EXAMPLE sk-ant-api03-abcdefghijklmnopqrstuvwxyz', {});
  for (const raw of analyzeSecrets(hits)) {
    assert.ok(catalog[raw.id], 'missing catalog entry for ' + raw.id);
  }
});

test('masking a short value hides all of it', () => {
  assert.equal(maskSecret('abc'), '••••••••');
  assert.equal(maskSecret('AKIAIOSFODNN7EXAMPLE').length, 8 + 8);
});
