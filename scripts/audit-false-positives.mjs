#!/usr/bin/env node
// False-positive audit harness.
//
//   node scripts/audit-false-positives.mjs [outDir] [start:end]
//
// Runs the scanner against a fixed list of public sites and a set of local
// fixtures that reproduce the behaviours that break scanners (a SPA that answers
// 200 to everything, a host that forbids everything, a broken server, a static
// host with one real leak, a site that claims a WordPress version it is not).
//
// The fixtures are the important half: on those, ground truth is known. On the
// public sites, every finding still has to be checked by hand before it counts.
//
// Only run this against sites you are allowed to test. The list below is
// deliberately small and public; add your own targets, not other people's.

import { writeFile, mkdir } from 'node:fs/promises';
import { createServer } from 'node:http';
import { scan } from '../src/scan.js';

const PUBLIC_TARGETS = [
  'https://example.com/',
  'https://example.org/',
  'https://www.iana.org/',
  'https://badssl.com/',
  'https://httpbin.org/',
  'https://nginx.org/',
  'https://wordpress.org/',
  'https://www.php.net/',
  'https://jquery.com/',
  'https://www.cloudflare.com/'
];

const SPA_INDEX = `<!doctype html><html><head><title>App</title></head>
<body><div id="root"></div><script src="/assets/app.4f2c1a.js"></script></body></html>`;

const FAKE_WORDPRESS = `<!doctype html><html><head><title>Blog</title>
<meta name="generator" content="WordPress 5.8.1" />
<script src="/wp-includes/js/jquery/jquery-3.4.1.min.js"></script></head>
<body><h1>Blog</h1><a href="/?p=1">post</a></body></html>`;

/**
 * @param {(request: import('node:http').IncomingMessage, response: import('node:http').ServerResponse) => void} handler
 */
async function listen(handler) {
  const server = createServer((request, response) => handler(request, response));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = /** @type {any} */ (server.address());
  return { url: 'http://127.0.0.1:' + address.port + '/', server };
}

async function startFixtures() {
  const started = [];

  // Answers 200 with the same page for every path, with a permissive CORS header.
  started.push({
    label: 'fixture:spa-catchall',
    ...(await listen((request, response) => {
      response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'access-control-allow-origin': '*' });
      response.end(SPA_INDEX);
    }))
  });

  // Forbids everything: the scanner must not invent exposed paths here.
  started.push({
    label: 'fixture:forbidden-everything',
    ...(await listen((request, response) => {
      response.writeHead(403, { 'content-type': 'text/html' });
      response.end('<html><body>Forbidden</body></html>');
    }))
  });

  // Broken: 500s, truncated HTML, a stack trace.
  started.push({
    label: 'fixture:broken-500',
    ...(await listen((request, response) => {
      response.writeHead(500, { 'content-type': 'text/html' });
      response.end('Fatal error: Uncaught Error: boom in /var/www/app/index.php:12\nStack trace:\n#0 {main}');
    }))
  });

  // A clean static host with exactly one real leak.
  started.push({
    label: 'fixture:static-with-env-leak',
    ...(await listen((request, response) => {
      if (request.url === '/' || request.url === '/index.html') {
        response.writeHead(200, { 'content-type': 'text/html' });
        response.end('<!doctype html><html><head><title>Static</title></head><body>hi</body></html>');
        return;
      }
      if (request.url === '/.env') {
        response.writeHead(200, { 'content-type': 'text/plain' });
        response.end('APP_ENV=production\nDB_PASSWORD=supersecret\n');
        return;
      }
      response.writeHead(404, { 'content-type': 'text/html' });
      response.end('<html><body>404</body></html>');
    }))
  });

  // Claims a WordPress version and a jQuery version it does not run.
  started.push({
    label: 'fixture:fake-wordpress',
    ...(await listen((request, response) => {
      if (request.url === '/' || request.url === '/wp-login.php') {
        response.writeHead(200, { 'content-type': 'text/html' });
        response.end(FAKE_WORDPRESS);
        return;
      }
      response.writeHead(404, { 'content-type': 'text/html' });
      response.end('<html><body>404</body></html>');
    }))
  });

  return started;
}

const outDir = process.argv[2] || '/tmp/mirsad-audit';
const slice = (process.argv[3] || '').split(':').map(Number);
const targets =
  slice.length === 2 && !Number.isNaN(slice[0]) ? PUBLIC_TARGETS.slice(slice[0], slice[1]) : PUBLIC_TARGETS;

await mkdir(outDir, { recursive: true });
const fixtures = await startFixtures();

const rows = [];

async function runOne(target) {
  try {
    const result = await scan(target.url, {
      timeoutMs: 8000,
      requestsPerSecond: 4,
      concurrency: 3,
      probePorts: target.options?.probePorts ?? true,
      dns: target.options?.dns ?? true,
      allowPrivate: target.options?.allowPrivate ?? false,
      crawl: true,
      discover: target.options?.discover ?? false,
      related: null
    });
    await writeFile(
      outDir + '/' + target.label.replace(/[^a-z0-9]+/gi, '-') + '.json',
      JSON.stringify(result, null, 2)
    );
    console.log('· ' + target.label + ' → ' + result.findings.length + ' findings');
    for (const finding of result.findings) {
      rows.push({ target: target.label, id: finding.id, severity: finding.severity, evidence: finding.evidence });
    }
  } catch (error) {
    console.log('· ' + target.label + ' → FAILED: ' + (error instanceof Error ? error.message : error));
    rows.push({ target: target.label, error: String(error) });
  }
}

const work = [
  ...targets.map((url) => ({ label: url, url, options: { discover: false } })),
  ...fixtures.map((fixture) => ({
    label: fixture.label,
    url: fixture.url,
    options: { allowPrivate: true, probePorts: false, dns: false, discover: true }
  }))
];

// Targets run concurrently: the per-host rate limit is unchanged and each target
// is a different host, so this is not a burst at any one of them.
const chunks = [];
for (let index = 0; index < work.length; index += 20) chunks.push(work.slice(index, index + 20));
for (const chunk of chunks) await Promise.all(chunk.map(runOne));

await Promise.all(fixtures.map((fixture) => new Promise((resolve) => fixture.server.close(() => resolve(undefined)))));
await writeFile(outDir + '/rows.json', JSON.stringify(rows, null, 2));

const counts = new Map();
for (const row of rows) {
  if (!row.id) continue;
  if (!counts.has(row.id)) counts.set(row.id, { id: row.id, severity: row.severity, n: 0, targets: [] });
  const entry = counts.get(row.id);
  entry.n += 1;
  entry.targets.push(row.target.replace('https://', '').replace(/\/$/, ''));
}

console.log('\n=== findings by id ===');
for (const entry of [...counts.values()].sort((a, b) => b.n - a.n)) {
  console.log(
    String(entry.n).padStart(3) + '  ' + entry.severity.padEnd(8) + entry.id.padEnd(34) + entry.targets.join(', ').slice(0, 120)
  );
}
console.log('\ntotal: ' + rows.filter((row) => row.id).length + ' findings across ' + work.length + ' targets');
