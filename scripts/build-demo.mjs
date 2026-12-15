#!/usr/bin/env node
// Build the demo report.
//
//   node scripts/build-demo.mjs
//
// Serves the bundled fixture site on loopback, runs the full passive scan
// against it, and writes two files:
//
//   web/demo-report.js    the scan result as a module, so the page can render a
//                         complete report with no network and no scanning
//   web/demo-report.html  the full Arabic report, as a real file
//
// The fixture is a static site with the mistakes a small shop site actually
// makes: no security headers, an old jQuery by filename, a form that posts a
// price from the browser, an exposed .env, an exposed .git/HEAD, and two public
// API keys that are not secrets. Nothing here is a live target: the report is
// generated once, committed, and served as a file.

import { createServer } from 'node:http';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../src/scan.js';
import { renderHtmlReport } from '../src/report/html.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const SITE = join(ROOT, 'fixtures/demo-site');

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.css': 'text/css; charset=utf-8'
};

const ENV_FILE = 'APP_ENV=production\nAPP_KEY=base64:demo-not-a-real-key\nDB_HOST=127.0.0.1\nDB_PASSWORD=demo-password\n';
const GIT_HEAD = 'ref: refs/heads/main\n';

const server = createServer(async (request, response) => {
  const url = new URL(request.url || '/', 'http://127.0.0.1');
  const path = url.pathname === '/' ? '/index.html' : url.pathname;

  if (path === '/.env') {
    response.writeHead(200, { 'content-type': 'text/plain' });
    response.end(ENV_FILE);
    return;
  }
  if (path === '/.git/HEAD') {
    response.writeHead(200, { 'content-type': 'text/plain' });
    response.end(GIT_HEAD);
    return;
  }
  if (path === '/order.php' || path === '/admin/') {
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    response.end('<html><body>ok</body></html>');
    return;
  }

  const safe = normalize(path).replace(/^(\.\.[/\\])+/, '');
  try {
    const body = await readFile(join(SITE, safe));
    response.writeHead(200, { 'content-type': TYPES[extname(safe)] || 'application/octet-stream' });
    response.end(body);
  } catch {
    response.writeHead(404, { 'content-type': 'text/html; charset=utf-8' });
    response.end('<html><body><h1>404</h1></body></html>');
  }
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const address = /** @type {any} */ (server.address());
const target = 'http://127.0.0.1:' + address.port + '/';

console.log('بنجهّز التقرير من الموقع التجريبي على ' + target);

const result = await scan(target, {
  allowPrivate: true,
  timeoutMs: 8000,
  requestsPerSecond: 20,
  concurrency: 4,
  dns: false,
  probePorts: false,
  crawl: true,
  cve: true,
  related: null,
  active: null
});

await new Promise((resolve) => server.close(() => resolve(undefined)));

// The demo must not carry the loopback address around: a visitor should see a
// plausible site, not 127.0.0.1.
const host = 'shop.example';
const replace = (value) =>
  typeof value === 'string' ? value.split(target).join('https://' + host + '/').split(target.replace(/\/$/, '')).join('https://' + host) : value;

result.meta.target = replace(result.meta.target);
result.meta.host = host;
result.meta.finalUrl = replace(result.meta.finalUrl);
result.notes = result.notes.map(replace).filter((note) => !note.includes('منفذ'));
for (const finding of result.findings) {
  finding.evidence = replace(finding.evidence);
  if (finding.fix) {
    for (const key of Object.keys(finding.fix)) finding.fix[key] = replace(finding.fix[key]);
  }
}

await mkdir(join(ROOT, 'web'), { recursive: true });
await writeFile(
  join(ROOT, 'web/demo-report.js'),
  '// تقرير تجريبي مولّد. لتحديثه: node scripts/build-demo.mjs\nexport const demoReport = ' +
    JSON.stringify(result, null, 2) +
    ';\n',
  'utf8'
);
await writeFile(join(ROOT, 'web/demo-report.html'), renderHtmlReport(result), 'utf8');

console.log(
  'اتكتب: web/demo-report.js و web/demo-report.html — ' + result.findings.length + ' نتيجة، التقدير ' + result.summary.grade
);
