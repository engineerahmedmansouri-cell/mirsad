import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { scanAdminSurface } from '../src/analyze/bundle.js';
import { scan } from '../src/scan.js';
import { catalog } from '../src/content/index.js';

// A bundle that names its own admin surface: routes plus administrative call
// names, the way a single-page app ships them.
const APP = `
  var routes = ['#/home', '#/admin', '#/honor'];
  function adminGet(){return rpc('admin_get');}
  function adminResetStudent(id){return rpc('admin_reset_student');}
  function adminSetGrade(id,g){return rpc('admin_set_grade');}
`;

test('an admin surface in a public bundle is reported as a pointer, at info', () => {
  const findings = scanAdminSurface(APP, 'app.js');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, 'discovery.admin-surface');
  assert.ok(findings[0].params.identifiers >= 3);
  assert.ok(findings[0].params.routes >= 1);
  assert.equal(catalog['discovery.admin-surface'].severity, 'info');
});

test('one admin string on its own is not a surface', () => {
  assert.deepEqual(scanAdminSurface("var isAdmin = false;", 'app.js'), []);
  assert.deepEqual(scanAdminSurface("fetch('/api/products')", 'app.js'), []);
  assert.deepEqual(scanAdminSurface('', 'app.js'), []);
});

test('the scan reads the page bundle and reports the admin surface it finds', async () => {
  const server = createServer((request, response) => {
    const url = new URL(request.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/') {
      response.writeHead(200, { 'content-type': 'text/html' });
      response.end('<!doctype html><html><body><script src="/app.js" defer></script></body></html>');
      return;
    }
    if (url.pathname === '/app.js') {
      response.writeHead(200, { 'content-type': 'text/javascript' });
      response.end(APP);
      return;
    }
    response.writeHead(404, { 'content-type': 'text/html' });
    response.end('not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = /** @type {any} */ (server.address());

  try {
    const result = await scan('http://127.0.0.1:' + address.port + '/', {
      allowPrivate: true,
      dns: false,
      probePorts: false,
      discover: false,
      crawl: false,
      cve: false,
      skip: ['email', 'tls', 'cors', 'assets', 'cookies', 'info', 'paths']
    });
    const ids = result.findings.map((finding) => finding.id);
    assert.ok(ids.includes('discovery.admin-surface'), 'the bundle should be read');
  } finally {
    await new Promise((resolve) => server.close(() => resolve(undefined)));
  }
});
