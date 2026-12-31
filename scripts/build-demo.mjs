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
//
//   node scripts/build-demo.mjs --check
//
// rebuilds the report in memory and fails when the committed copy no longer
// matches the fixture. That is the CI guard: the demo cannot go stale, because a
// fixture change without a rebuild breaks the build.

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

// The demo must be the same file on a laptop and on a CI runner: no network, no
// cache that moves under it. The recorded NVD answer for the fixture's jQuery is
// committed, and it is never re-fetched, so the report shows the same five CVEs
// every time.
const NVD_FIXTURE = join(ROOT, 'fixtures/demo-nvd-products.json');

const result = await scan(target, {
  allowPrivate: true,
  cveCachePath: NVD_FIXTURE,
  cveCacheTtlMs: Infinity,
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
// plausible site, not 127.0.0.1:39481. The port is random on every run, so this
// also has to be total: one missed string makes the committed report differ from
// a fresh build for no reason.
const host = 'shop.example';
const origin = target.replace(/\/$/, '');
const demoUrl = 'https://' + host;

/** @param {any} value @returns {any} */
function relabel(value) {
  if (typeof value === 'string') {
    return value.split(target).join(demoUrl + '/').split(origin).join(demoUrl);
  }
  if (Array.isArray(value)) return value.map(relabel);
  if (value && typeof value === 'object') {
    /** @type {Record<string, any>} */
    const out = {};
    for (const [key, inner] of Object.entries(value)) out[key] = relabel(inner);
    return out;
  }
  return value;
}

const demo = relabel(result);
// The cache path is local implementation detail. Keeping it in the generated
// report would make the CI check depend on the runner's checkout directory.
if (demo.cveLive?.meta) delete demo.cveLive.meta.cachePath;
demo.meta.host = host;
demo.notes = demo.notes.filter((note) => !note.includes('المنافذ'));

const DEMO_JS = join(ROOT, 'web/demo-report.js');
const DEMO_HTML = join(ROOT, 'web/demo-report.html');

// Timing and request counts move between runs and say nothing about the fixture.
// The check ignores them; the committed file keeps what the run actually saw.
const VOLATILE = ['startedAt', 'finishedAt', 'durationMs', 'requests', 'failedRequests'];
const stable = (value) => {
  const copy = JSON.parse(JSON.stringify(value));
  for (const key of VOLATILE) delete copy.meta?.[key];
  return JSON.stringify(copy, null, 2);
};

if (process.argv.includes('--check')) {
  let committed = '';
  try {
    const file = await readFile(DEMO_JS, 'utf8');
    committed = file.slice(file.indexOf('{'), file.lastIndexOf('}') + 1);
  } catch {
    console.error('مفيش تقرير تجريبي متسجل. شغّل: node scripts/build-demo.mjs');
    process.exitCode = 1;
    process.exit();
  }

  const fresh = JSON.parse(stable(demo));
  let existing;
  try {
    existing = JSON.parse(committed);
  } catch {
    console.error('التقرير المتسجل مش JSON صالح. أعد توليده: node scripts/build-demo.mjs');
    process.exitCode = 1;
    process.exit();
  }

  if (stable(existing) !== stable(fresh)) {
    console.error('التقرير التجريبي المتسجل مش مطابق للموقع التجريبي الحالي.');
    console.error('أعد توليده: node scripts/build-demo.mjs');
    process.exitCode = 1;
    process.exit();
  }

  console.log('✓ التقرير التجريبي مطابق للموقع التجريبي (' + demo.findings.length + ' نتيجة)');
  process.exit();
}

await mkdir(join(ROOT, 'web'), { recursive: true });
await writeFile(
  join(ROOT, 'web/demo-report.js'),
  '// تقرير تجريبي مولّد. لتحديثه: node scripts/build-demo.mjs\nexport const demoReport = ' +
    JSON.stringify(demo, null, 2) +
    ';\n',
  'utf8'
);
await writeFile(join(ROOT, 'web/demo-report.html'), renderHtmlReport(demo), 'utf8');

console.log(
  'اتكتب: web/demo-report.js و web/demo-report.html — ' + demo.findings.length + ' نتيجة، التقدير ' + demo.summary.grade
);
