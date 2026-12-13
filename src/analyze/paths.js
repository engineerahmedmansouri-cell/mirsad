// Exposed path analysis.
//
// The hard part is not finding a 200; it is not reporting a false one. Every
// probe compares against a baseline request to a path that cannot exist, so a
// site that answers 200 with its home page to everything does not produce a
// page full of fake findings. A hit also has to match the signature of the file
// it claims to be.

import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';

/**
 * @typedef {Object} PathProbe
 * @property {string} path
 * @property {string} id
 * @property {'text'|'binary'} kind
 * @property {(body: string, response: {status: number, contentType: string, bytes: number}) => boolean} [detect]
 */

/** @param {string} body */
const detectGitHead = (body) => /^ref:\s+refs\//m.test(body) || /^[0-9a-f]{40}\s*$/m.test(body);
/** @param {string} body */
const detectGitConfig = (body) => /\[core\]/i.test(body) && /repositoryformatversion/i.test(body);
/** @param {string} body */
const detectEnv = (body) =>
  !/<html/i.test(body) &&
  /^[A-Z][A-Z0-9_]{2,}\s*=/m.test(body) &&
  /(KEY|SECRET|TOKEN|PASSWORD|PASS|USER|HOST|DATABASE|URL|DSN)/i.test(body);
/** @param {string} body */
const detectSql = (body) => /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump|LOCK TABLES)/i.test(body);
/** @param {string} body */
const detectSourceCode = (body) =>
  /<\?php/i.test(body) || /(def |import |require\()/.test(body.slice(0, 2000));
/** @param {string} body */
const detectSourceMap = (body) => {
  const text = body.trim();
  if (!text.startsWith('{')) return false;
  return /"mappings"\s*:/.test(text) && /"sources"\s*:/.test(text);
};
/** @param {string} body */
const detectDirectoryListing = (body) => /<title>\s*Index of \//i.test(body) || /Directory listing for/i.test(body);
/** @param {string} body */
const detectPhpinfo = (body) => /(PHP Version|phpinfo\(\)|PHP Credits)/i.test(body);
/** @param {string} body */
const detectServerStatus = (body) => /Apache Server Status/i.test(body);
/** @param {string} body */
const detectActuator = (body) => /"(propertySources|activeProfiles|_links)"\s*:/.test(body);
/** @param {string} body */
const detectElmah = (body) => /Error Log for|elmah/i.test(body);
/** @param {string} body */
const detectAdminer = (body) => /adminer/i.test(body) && /<form|<input/i.test(body);
/** @param {string} body */
const detectWpLogin = (body) => /(user_login|wp-submit|wp-login)/i.test(body);
/** @param {string} body */
const detectCrossdomain = (body) => /allow-access-from[^>]*domain\s*=\s*"\*"/i.test(body);

/**
 * The v1 probe list. Order matters only for the report; all of them are GETs of
 * a path a normal visitor could type.
 * @type {PathProbe[]}
 */
export const PATH_PROBES = [
  { path: '/.git/HEAD', id: 'paths.git.exposed', kind: 'text', detect: detectGitHead },
  { path: '/.git/config', id: 'paths.git.exposed', kind: 'text', detect: detectGitConfig },
  { path: '/.env', id: 'paths.env.exposed', kind: 'text', detect: detectEnv },
  { path: '/.env.local', id: 'paths.env.exposed', kind: 'text', detect: detectEnv },
  { path: '/.env.production', id: 'paths.env.exposed', kind: 'text', detect: detectEnv },
  { path: '/.svn/entries', id: 'paths.svn.exposed', kind: 'text', detect: (body) => /^\d+\s*$/m.test(body) && !/<html/i.test(body) },
  { path: '/.DS_Store', id: 'paths.ds-store.exposed', kind: 'binary' },
  { path: '/backup.zip', id: 'paths.backup.exposed', kind: 'binary' },
  { path: '/backup.sql', id: 'paths.backup.exposed', kind: 'text', detect: detectSql },
  { path: '/database.sql', id: 'paths.backup.exposed', kind: 'text', detect: detectSql },
  { path: '/db.sql', id: 'paths.backup.exposed', kind: 'text', detect: detectSql },
  { path: '/www.zip', id: 'paths.backup.exposed', kind: 'binary' },
  { path: '/site.zip', id: 'paths.backup.exposed', kind: 'binary' },
  { path: '/index.php.bak', id: 'paths.backup.exposed', kind: 'text', detect: detectSourceCode },
  { path: '/config.php.bak', id: 'paths.backup.exposed', kind: 'text', detect: detectSourceCode },
  { path: '/phpinfo.php', id: 'paths.phpinfo.exposed', kind: 'text', detect: detectPhpinfo },
  { path: '/server-status', id: 'paths.debug.endpoint', kind: 'text', detect: detectServerStatus },
  { path: '/actuator/env', id: 'paths.debug.endpoint', kind: 'text', detect: detectActuator },
  { path: '/actuator/health', id: 'paths.debug.endpoint', kind: 'text', detect: (body) => /"status"\s*:\s*"UP"/.test(body) },
  { path: '/elmah.axd', id: 'paths.debug.endpoint', kind: 'text', detect: detectElmah },
  { path: '/adminer.php', id: 'paths.admin.panel', kind: 'text', detect: detectAdminer },
  { path: '/wp-login.php', id: 'paths.admin.panel', kind: 'text', detect: detectWpLogin },
  { path: '/crossdomain.xml', id: 'paths.crossdomain.permissive', kind: 'text', detect: detectCrossdomain },
  { path: '/.well-known/security.txt', id: 'paths.security-txt.missing', kind: 'text', detect: (body) => /Contact:/i.test(body) }
];

/**
 * Normalise a body for comparison: case, whitespace and length noise removed.
 * @param {string|null} body
 * @returns {string}
 */
export function normalizeBody(body) {
  return String(body || '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
    .slice(0, 600);
}

/**
 * Does this response look like the site's catch-all page?
 * @param {{status: number, body: string|null, bytes: number}} response
 * @param {{status: number, body: string|null, bytes: number}|null} baseline
 * @returns {boolean}
 */
export function isSoftNotFound(response, baseline) {
  if (!baseline) return false;
  if (response.status !== baseline.status) return false;
  if (response.status === 200) {
    const a = normalizeBody(response.body);
    const b = normalizeBody(baseline.body);
    if (a && b && a === b) return true;
    if (a && b && a.slice(0, 120) === b.slice(0, 120)) return true;
    if (baseline.bytes > 0 && Math.abs(response.bytes - baseline.bytes) / baseline.bytes < 0.02) return true;
  }
  return false;
}

/**
 * @typedef {Object} ProbeResult
 * @property {PathProbe} probe
 * @property {number} status
 * @property {string} contentType
 * @property {string|null} body
 * @property {number} bytes
 * @property {string|null} [error]
 * @property {boolean} [skippedByRobots]
 */

/**
 * @param {ProbeResult[]} results
 * @param {{status: number, body: string|null, bytes: number}|null} baseline
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzePaths(results, baseline) {
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  let securityTxtFound = false;

  for (const result of results) {
    if (result.error || result.skippedByRobots) continue;
    const ok = result.status >= 200 && result.status < 300;
    if (!ok) continue;
    if (isSoftNotFound(result, baseline)) continue;

    const probe = result.probe;

    if (probe.id === 'paths.security-txt.missing') {
      if (probe.detect && probe.detect(result.body || '', result)) {
        securityTxtFound = true;
      }
      continue;
    }

    let hit = false;
    if (probe.kind === 'binary') {
      const type = result.contentType.toLowerCase();
      hit = result.bytes > 0 && !type.includes('text/html');
    } else if (probe.detect) {
      hit = probe.detect(result.body || '', result);
    }

    if (!hit) continue;

    const evidence =
      cleanText(result.probe.path) +
      ' رجّع ' +
      result.status +
      (result.contentType ? ' (' + cleanText(result.contentType).slice(0, 60) + ')' : '');

    findings.push(finding(probe.id, evidence, { path: result.probe.path, status: result.status }));
  }

  if (!securityTxtFound) {
    findings.push(finding('paths.security-txt.missing', '/.well-known/security.txt غير موجود.'));
  }

  return findings;
}

/**
 * Probe results for discovered source maps.
 * @param {string[]} mapUrls
 * @param {(url: string) => Promise<{status: number, contentType: string, body: string|null, bytes: number}>} fetchMap
 * @returns {Promise<import('../core/findings.js').RawFinding[]>}
 */
export async function analyzeSourceMaps(mapUrls, fetchMap) {
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  for (const url of mapUrls.slice(0, 5)) {
    try {
      const response = await fetchMap(url);
      if (response.status === 200 && detectSourceMap(response.body || '')) {
        findings.push(finding('paths.sourcemap.exposed', cleanText(url), { path: url }));
      }
    } catch {
      /* a map that cannot be fetched is not a finding */
    }
  }
  return findings;
}

export const __testing = { detectGitHead, detectEnv, detectSql, detectSourceMap, detectDirectoryListing };

/**
 * Directory listing on the page itself.
 * @param {string|null|undefined} html
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeDirectoryListing(html) {
  if (!html) return [];
  if (!detectDirectoryListing(String(html))) return [];
  return [finding('paths.directory-listing', 'الصفحة الرئيسية نفسها بتعرض قايمة ملفات.')];
}
