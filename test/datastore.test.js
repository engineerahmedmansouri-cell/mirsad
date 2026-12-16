import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { findDataStore, analyzeDatastore } from '../src/analyze/datastore.js';
import { probeAnonRead } from '../src/discovery/datastore.js';
import { scan } from '../src/scan.js';
import { catalog } from '../src/content/index.js';

const ANON_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiIsImlzcyI6InN1cGFiYXNlIn0.c2lnbmF0dXJl';
const SERVICE_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2lnbmF0dXJl';

test('the public key and project URL are found in a bundle', () => {
  const found = findDataStore("const CFG={url:'https://abcdefghijklmnopqrst.supabase.co',key:'sb_publishable_abcDEF123456_xyz'}");
  assert.equal(found.url, 'https://abcdefghijklmnopqrst.supabase.co');
  assert.equal(found.host, 'abcdefghijklmnopqrst');
  assert.equal(found.key, 'sb_publishable_abcDEF123456_xyz');
});

test('an anon JWT is a public key; a service_role JWT is not', () => {
  const url = 'https://abcdefghijklmnopqrst.supabase.co';
  assert.ok(findDataStore('url:' + url + ' key:' + ANON_JWT));
  assert.equal(findDataStore('url:' + url + ' key:' + SERVICE_JWT), null);
  assert.equal(findDataStore('nothing to see'), null);
});

test('a store that refuses every anonymous read produces no finding', () => {
  assert.deepEqual(analyzeDatastore({ host: 'x', checked: 9, readable: [] }), []);
});

test('public tables are a plain note, not an alarm', () => {
  const findings = analyzeDatastore({
    host: 'abcdefghijklmnopqrst',
    checked: 9,
    readable: [
      { name: 'games', rows: 3 },
      { name: 'tips', rows: 6 }
    ]
  });
  assert.equal(findings.length, 1, 'only the summary line');
  assert.equal(findings[0].id, 'data.anon-read');
  assert.equal(findings[0].params.tables, 2);
  assert.equal(findings[0].params.checked, 9);
  assert.equal(findings[0].params.refused, 7);
  assert.equal(catalog['data.anon-read'].severity, 'info');
});

test('a readable table that looks like people or money is raised to high', () => {
  const findings = analyzeDatastore({
    host: 'abcdefghijklmnopqrst',
    checked: 6,
    readable: [
      { name: 'games', rows: 3 },
      { name: 'students', rows: 41 },
      { name: 'payments', rows: 12 }
    ]
  });
  const ids = findings.map((finding) => finding.id);
  assert.ok(ids.includes('data.anon-read'));
  assert.ok(ids.includes('data.anon-read.sensitive'));
  const loud = findings.find((finding) => finding.id === 'data.anon-read.sensitive');
  assert.equal(loud.params.tables, 2);
  assert.match(loud.evidence, /students \(41\)/);
  assert.equal(catalog['data.anon-read.sensitive'].severity, 'high');
});

test('the probe counts rows and never asks for one', async () => {
  const seen = [];
  const request = async (url, init) => {
    seen.push({ url, headers: init.headers });
    if (url.endsWith('/rest/v1/')) {
      return { status: 200, headers: {}, body: JSON.stringify({ definitions: { games: {}, students: {} } }) };
    }
    if (url.includes('/games?')) {
      return { status: 206, headers: { 'content-range': '*/3' }, body: '[]' };
    }
    return { status: 401, headers: {}, body: '{"message":"denied"}' };
  };
  const probe = await probeAnonRead({ url: 'https://abcdefghijklmnopqrst.supabase.co', key: 'sb_publishable_x' }, { request });
  assert.equal(probe.checked, 2);
  assert.deepEqual(probe.readable, [{ name: 'games', rows: 3 }]);
  for (const call of seen) {
    if (call.url.includes('select=')) assert.match(call.url, /limit=0/);
    assert.equal(call.headers.apikey, 'sb_publishable_x');
  }
});

test('the scan runs the probe only for the store the page actually ships', async () => {
  const server = createServer((request, response) => {
    const url = new URL(request.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/') {
      response.writeHead(200, { 'content-type': 'text/html' });
      response.end('<!doctype html><html><body><script src="/app.js" defer></script></body></html>');
      return;
    }
    if (url.pathname === '/app.js') {
      response.writeHead(200, { 'content-type': 'text/javascript' });
      response.end("const CFG={url:'https://abcdefghijklmnopqrst.supabase.co',key:'sb_publishable_abcDEF123456_xyz'};");
      return;
    }
    response.writeHead(404, { 'content-type': 'text/html' });
    response.end('not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = /** @type {any} */ (server.address());
  const target = 'http://127.0.0.1:' + address.port + '/';

  const fakeStore = async (url, init) => {
    if (url.startsWith('https://abcdefghijklmnopqrst.supabase.co/rest/v1/')) {
      if (url.endsWith('/rest/v1/')) {
        return new Response(JSON.stringify({ definitions: { students: {}, games: {} } }), { status: 200 });
      }
      if (url.includes('/students?')) {
        return new Response('[]', { status: 206, headers: { 'content-range': '*/41' } });
      }
      return new Response('[]', { status: 200, headers: { 'content-range': '*/2' } });
    }
    return fetch(url, init);
  };

  try {
    const result = await scan(target, {
      allowPrivate: true,
      dns: false,
      probePorts: false,
      discover: false,
      crawl: false,
      cve: false,
      fetchImpl: fakeStore,
      skip: ['email', 'tls', 'cors', 'assets', 'cookies', 'info', 'paths']
    });
    const summary = result.findings.find((finding) => finding.id === 'data.anon-read');
    assert.ok(summary, 'the anonymous read should be reported');
    assert.match(summary.evidence, /students \(41\)/);
    assert.match(summary.evidence, /games \(2\)/);
    const loud = result.findings.find((finding) => finding.id === 'data.anon-read.sensitive');
    assert.ok(loud, 'a readable students table is a high');
    assert.equal(loud.severity, 'high');
  } finally {
    await new Promise((resolve) => server.close(() => resolve(undefined)));
  }
});
