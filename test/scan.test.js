import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { scan } from '../src/scan.js';
import { TargetError } from '../src/core/net-address.js';

const NOT_FOUND_PAGE = '<!doctype html><html><body><h1>Not found</h1><p>The page you asked for is not here.</p></body></html>';

/**
 * A tiny site that behaves the way a badly configured one does: no security
 * headers, a catch-all 200 for unknown paths, and a .env file sitting in the
 * web root.
 * @returns {Promise<{url: string, close: () => Promise<void>}>}
 */
async function startFixture() {
  const server = createServer((request, response) => {
    const url = new URL(request.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/') {
      response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', server: 'FixtureServer/1.0' });
      response.end('<!doctype html><html><head><title>Fixture</title></head><body><h1>Hi</h1></body></html>');
      return;
    }
    if (url.pathname === '/robots.txt') {
      response.writeHead(200, { 'content-type': 'text/plain' });
      response.end('User-agent: *\nDisallow: /admin/\n');
      return;
    }
    if (url.pathname === '/.env') {
      response.writeHead(200, { 'content-type': 'text/plain' });
      response.end('APP_KEY=abc123\nDB_PASSWORD=hunter2\n');
      return;
    }
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    response.end(NOT_FOUND_PAGE);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = /** @type {any} */ (server.address());
  return {
    url: 'http://127.0.0.1:' + address.port + '/',
    close: () => new Promise((resolve) => server.close(() => resolve(undefined)))
  };
}

test('a full scan against a local fixture finds the real problems and nothing invented', async () => {
  const fixture = await startFixture();
  try {
    const result = await scan(fixture.url, {
      allowPrivate: true,
      dns: false,
      probePorts: false,
      discover: false,
      crawl: false,
      cve: false,
      skip: ['email', 'tls', 'secrets', 'cors', 'assets', 'cookies', 'info']
    });

    const ids = result.findings.map((finding) => finding.id);
    assert.ok(ids.includes('headers.csp.missing'), 'CSP should be reported');
    assert.ok(ids.includes('paths.env.exposed'), '.env should be reported');
    assert.ok(!ids.includes('paths.git.exposed'), 'a 404 path must not be reported');
    assert.ok(!ids.includes('paths.phpinfo.exposed'), 'the catch-all page must not be reported');
    assert.ok(result.meta.requests > 0);
    assert.equal(result.robots.fetched, true);
  } finally {
    await fixture.close();
  }
});

test('the same fixture with hardened headers reports far less', async () => {
  const server = createServer((request, response) => {
    response.writeHead(200, {
      'content-type': 'text/html',
      'content-security-policy':
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests",
      'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=()',
      'cross-origin-opener-policy': 'same-origin',
      'cross-origin-resource-policy': 'same-origin',
      'x-frame-options': 'DENY'
    });
    response.end('<!doctype html><html><body>ok</body></html>');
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
      skip: ['email', 'tls', 'secrets', 'cors', 'assets', 'cookies', 'info', 'paths']
    });
    assert.deepEqual(result.findings, []);
    assert.equal(result.summary.score, 100);
  } finally {
    await new Promise((resolve) => server.close(() => resolve(undefined)));
  }
});

test('a private target is refused without the explicit flag', async () => {
  await assert.rejects(
    () => scan('http://127.0.0.1:9/', { dns: false, probePorts: false, discover: false, crawl: false }),
    TargetError
  );
});

test('the active module refuses to run when the authorization names another host', async () => {
  await assert.rejects(
    () =>
      scan('https://example.com/', {
        active: { enabled: true, authorizedFor: 'not-example.com' },
        dns: false,
        probePorts: false,
        discover: false,
        crawl: false,
        skip: ['email', 'tls', 'secrets', 'cors', 'assets', 'cookies', 'info', 'paths']
      }),
    TargetError
  );
});
