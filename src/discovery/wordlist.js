// Content discovery from the bundled wordlist.
//
// Three rules keep this from being a nuisance:
//   1. robots.txt is checked for every path, and a disallowed path is skipped.
//   2. Every request goes through the same limiter as the rest of the scan.
//   3. If the site starts answering with refusals (403/429/503) in a run, the
//      discovery stops instead of pushing through. That is what a WAF looks
//      like from the outside, and hammering it is how an operator gets their
//      IP blocked or the host's security team called.

import { readFile } from 'node:fs/promises';
import { safeFetch } from '../core/http.js';
import { isPathAllowed } from '../core/robots.js';
import { isSoftNotFound } from '../analyze/paths.js';

export const DEFAULT_WORDLIST = new URL('../../wordlists/common.txt', import.meta.url);

const SENSITIVE_PATTERNS = [
  { pattern: /(\.git|\.svn|\.env|\.htpasswd|backup|\.sql|\.zip|\.bak|dump|secret|credential|private|id_rsa|\.pem|serviceaccount)/i, severity: 'high' },
  { pattern: /(admin|phpmyadmin|adminer|manager|console|dashboard|jenkins|grafana|kibana|phpinfo|server-status|actuator|debug|trace|profiler|telescope|\.log)/i, severity: 'medium' },
  { pattern: /(test|dev|staging|demo|old|tmp|sample|upload|files|docs)/i, severity: 'low' }
];

/**
 * @param {string} text
 * @returns {{path: string, tag: string}[]}
 */
export function parseWordlist(text) {
  const out = [];
  const seen = new Set();
  let tag = 'general';
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('#')) {
      const heading = line.replace(/^#+\s*/, '').trim();
      if (heading && !/^Mirsad common paths/.test(heading)) tag = heading;
      continue;
    }
    let path = line;
    if (!path.startsWith('/')) path = '/' + path;
    if (path.includes('..')) continue;
    if (seen.has(path)) continue;
    seen.add(path);
    out.push({ path, tag });
  }
  return out;
}

/**
 * Load the bundled wordlist from disk.
 * @param {string|URL} [source]
 * @returns {Promise<{path: string, tag: string}[]>}
 */
export async function loadWordlist(source = DEFAULT_WORDLIST) {
  const text = await readFile(source, 'utf8');
  return parseWordlist(text);
}

/**
 * @param {string} path
 * @returns {'high'|'medium'|'low'|'info'}
 */
export function classifyPath(path) {
  for (const rule of SENSITIVE_PATTERNS) {
    if (rule.pattern.test(path)) return /** @type {any} */ (rule.severity);
  }
  return 'info';
}

/**
 * @typedef {Object} DiscoveryOptions
 * @property {string} origin
 * @property {{path: string, tag: string}[]} wordlist
 * @property {{run: <T>(task: () => Promise<T>) => Promise<T>}} limiter
 * @property {import('../core/robots.js').RobotsPolicy} robots
 * @property {{status: number, body: string|null, bytes: number}|null} baseline
 * @property {number} [maxRequests]
 * @property {number} [timeoutMs]
 * @property {number} [wafThreshold]
 * @property {typeof fetch} [fetchImpl]
 * @property {(done: number, total: number) => void} [onProgress]
 */

/**
 * @param {DiscoveryOptions} options
 * @returns {Promise<{
 *   found: {path: string, status: number, contentType: string, bytes: number, severity: string, tag: string}[],
 *   skippedByRobots: number,
 *   wafStopped: boolean,
 *   requests: number
 * }>}
 */
export async function discoverPaths(options) {
  const {
    origin,
    wordlist,
    limiter,
    robots,
    baseline,
    maxRequests = 260,
    timeoutMs = 8000,
    wafThreshold = 12,
    fetchImpl,
    onProgress = () => {}
  } = options;

  const found = [];
  let skippedByRobots = 0;
  let requests = 0;
  let refusals = 0;
  let wafStopped = false;
  const base = origin.replace(/\/$/, '');

  for (const entry of wordlist) {
    if (requests >= maxRequests) break;
    if (!isPathAllowed(robots, entry.path).allowed) {
      skippedByRobots += 1;
      continue;
    }
    requests += 1;
    if (requests % 25 === 0) onProgress(requests, Math.min(maxRequests, wordlist.length));

    let response;
    try {
      response = await limiter.run(() =>
        safeFetch(base + entry.path, { timeoutMs, maxBytes: 64 * 1024, fetchImpl })
      );
    } catch {
      continue;
    }

    if ([403, 429, 503].includes(response.status)) {
      refusals += 1;
      if (refusals >= wafThreshold) {
        wafStopped = true;
        break;
      }
      continue;
    }
    refusals = 0;

    if (response.status !== 200 && response.status !== 401) continue;
    if (isSoftNotFound({ status: response.status, body: response.body, bytes: response.bytes }, baseline)) continue;

    const contentType = String(response.headers['content-type'] || '');
    found.push({
      path: entry.path,
      status: response.status,
      contentType: contentType.slice(0, 80),
      bytes: response.bytes,
      severity: classifyPath(entry.path),
      tag: entry.tag
    });
  }

  return { found, skippedByRobots, wafStopped, requests };
}
