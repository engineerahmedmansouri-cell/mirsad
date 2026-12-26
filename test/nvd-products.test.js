import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  CACHE_TTL_MS,
  MIN_INTERVAL_MS,
  cacheKey,
  cpeMatch,
  lookupComponents,
  readCve,
  severityFromScore
} from '../src/cve/nvd-products.js';

const NGINX = { technology: 'nginx', label: 'nginx', version: '1.18.0' };
const JQUERY = { technology: 'jquery', label: 'jQuery', version: '3.4.0' };

function nvdPayload(id = 'CVE-2021-23017', score = 7.7) {
  return {
    vulnerabilities: [
      {
        cve: {
          id,
          published: '2021-06-01T00:00:00.000',
          descriptions: [{ lang: 'en', value: 'A resolver issue in nginx.' }],
          metrics: { cvssMetricV31: [{ cvssData: { baseScore: score } }] },
          references: [{ url: 'https://nginx.org/en/security_advisories.html' }]
        }
      }
    ]
  };
}

function fakeFetch(payload, { status = 200 } = {}) {
  const calls = [];
  const impl = async (url) => {
    calls.push(String(url));
    return {
      status,
      ok: status >= 200 && status < 300,
      json: async () => payload
    };
  };
  impl.calls = calls;
  return impl;
}

async function cacheFile(entries) {
  const dir = await mkdtemp(join(tmpdir(), 'mirsad-nvd-'));
  const path = join(dir, 'nvd-products.json');
  await writeFile(path, JSON.stringify({ updatedAt: '2026-12-01T00:00:00.000Z', entries }), 'utf8');
  return path;
}

test('a fresh cache entry answers without a request', async () => {
  const path = await cacheFile({
    [cacheKey('nginx', '1.18.0')]: {
      fetchedAt: new Date().toISOString(),
      cves: [{ id: 'CVE-2021-23017', score: 7.7, severity: 'high', references: [] }]
    }
  });
  const fetchImpl = fakeFetch(nvdPayload());

  const result = await lookupComponents([NGINX], { fetchImpl, cachePath: path });

  assert.equal(fetchImpl.calls.length, 0);
  assert.equal(result.vulnerable.length, 1);
  assert.equal(result.items[0].source, 'cache');
  assert.equal(result.meta.queries, 0);
});

test('a stale cache entry is used when the API fails', async () => {
  const old = new Date(Date.now() - CACHE_TTL_MS * 2).toISOString();
  const path = await cacheFile({
    [cacheKey('nginx', '1.18.0')]: {
      fetchedAt: old,
      cves: [{ id: 'CVE-2021-23017', score: 7.7, severity: 'high', references: [] }]
    }
  });
  const fetchImpl = async () => {
    throw new Error('network down');
  };

  const result = await lookupComponents([NGINX], { fetchImpl, cachePath: path });

  assert.equal(result.items[0].source, 'cache');
  assert.equal(result.items[0].stale, true);
  assert.equal(result.meta.stale, true);
  assert.equal(result.vulnerable.length, 1);
});

test('without a cache, a failed request is reported as unavailable and not as clean', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mirsad-nvd-'));
  const path = join(dir, 'nvd-products.json');
  const fetchImpl = async () => {
    throw new Error('network down');
  };

  const result = await lookupComponents([NGINX], { fetchImpl, cachePath: path });

  assert.equal(result.items[0].source, 'unavailable');
  assert.match(result.items[0].error, /network down/);
  assert.equal(result.vulnerable.length, 0);
  assert.equal(result.meta.failed, 1);
});

test('a live answer is written to the cache and read back', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mirsad-nvd-'));
  const path = join(dir, 'nvd-products.json');
  const fetchImpl = fakeFetch(nvdPayload());

  const first = await lookupComponents([NGINX], { fetchImpl, cachePath: path });
  assert.equal(first.items[0].source, 'live');
  assert.equal(first.meta.source, 'live');
  assert.equal(fetchImpl.calls[0].includes('virtualMatchString=cpe%3A2.3%3Aa%3Anginx%3Anginx%3A1.18.0'), true);

  const second = await lookupComponents([NGINX], { fetchImpl, cachePath: path });
  assert.equal(fetchImpl.calls.length, 1, 'the second lookup must come from the cache');
  assert.equal(second.items[0].source, 'cache');

  const stored = JSON.parse(await readFile(path, 'utf8'));
  assert.ok(stored.updatedAt);
  assert.equal(stored.entries[cacheKey('nginx', '1.18.0')].cves.length, 1);
});

test('queries are spaced and capped', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mirsad-nvd-'));
  const path = join(dir, 'nvd-products.json');
  const fetchImpl = fakeFetch(nvdPayload());
  const slept = [];

  const result = await lookupComponents([NGINX, JQUERY, { technology: 'php', label: 'PHP', version: '7.4.0' }], {
    fetchImpl,
    cachePath: path,
    maxQueries: 2,
    sleep: async (ms) => slept.push(ms)
  });

  assert.equal(fetchImpl.calls.length, 2);
  assert.deepEqual(slept, [MIN_INTERVAL_MS]);
  assert.equal(result.meta.skipped, 1);
});

test('a component with no version and no CPE name is never queried', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mirsad-nvd-'));
  const path = join(dir, 'nvd-products.json');
  const fetchImpl = fakeFetch(nvdPayload());

  const result = await lookupComponents(
    [{ technology: 'nginx', label: 'nginx', version: null }, { technology: 'mystery', label: 'Mystery', version: '1.0' }],
    { fetchImpl, cachePath: path }
  );

  assert.equal(fetchImpl.calls.length, 0);
  assert.equal(result.items.length, 0);
});

test('the CPE name carries the version and nothing else', () => {
  assert.equal(cpeMatch('nginx', '1.18.0'), 'cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*');
  assert.equal(cpeMatch('apache', '2.4.49'), 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*');
  assert.equal(cpeMatch('mystery', '1.0'), null);
});

test('a CVSS score maps to a severity', () => {
  assert.equal(severityFromScore(9.8), 'critical');
  assert.equal(severityFromScore(7.5), 'high');
  assert.equal(severityFromScore(5), 'medium');
  assert.equal(severityFromScore(0.1), 'low');
  assert.equal(severityFromScore(null), 'info');
});

test('readCve keeps the fields the report needs', () => {
  const cve = readCve(nvdPayload().vulnerabilities[0].cve);
  assert.equal(cve.id, 'CVE-2021-23017');
  assert.equal(cve.score, 7.7);
  assert.equal(cve.severity, 'high');
  assert.equal(cve.references[0], 'https://nginx.org/en/security_advisories.html');
  assert.match(cve.summary, /resolver issue/);
});
