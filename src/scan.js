// The scanner. Everything a single run does lives here.
//
// Order matters: the target is validated and resolved before any request, the
// main page is fetched once and reused by several checks, robots.txt is read
// before any path work, every request goes through one limiter, and the active
// module refuses to run unless it was explicitly authorized for this host.

import { fileURLToPath } from 'node:url';
import { VERSION } from './version.js';
import { normalizeTarget, TargetError, parseIPv4, parseIPv6 } from './core/net-address.js';
import { safeFetch, HttpError } from './core/http.js';
import { createLimiter } from './core/limiter.js';
import { parseRobots, isPathAllowed, emptyRobotsPolicy } from './core/robots.js';
import { materializeAll, finding } from './core/findings.js';
import { catalog } from './content/index.js';
import { sortFindings, countBySeverity, scoreFindings } from './core/severity.js';
import { stripQuery } from './core/urls.js';
import { cleanText } from './core/text.js';

import { analyzeHeaders, analyzeHttpsRedirect } from './analyze/headers.js';
import { analyzeCookies } from './analyze/cookies.js';
import { analyzeCors, PROBE_ORIGIN } from './analyze/cors.js';
import { extractResources, analyzeAssets } from './analyze/html.js';
import { analyzeInfoDisclosure } from './analyze/info.js';
import { scanSecrets, analyzeSecrets } from './analyze/secrets.js';
import { scanAdminSurface } from './analyze/bundle.js';
import { findDataStore, findTableNames, analyzeDatastore } from './analyze/datastore.js';
import { probeAnonRead } from './discovery/datastore.js';
import { analyzeTls } from './analyze/tls.js';
import { PATH_PROBES, analyzePaths, analyzeSourceMaps, analyzeDirectoryListing } from './analyze/paths.js';
import { analyzeEmail } from './analyze/email.js';
import { checkResolvedAddresses } from './node/resolve.js';
import { probeTls } from './node/tls-probe.js';
import { collectEmailRecords } from './core/dns.js';
import { platformFor } from './core/platforms.js';
import { loadTemplates, runTemplates } from './templates/engine.js';
import { probePorts } from './discovery/ports.js';
import { loadWordlist, discoverPaths } from './discovery/wordlist.js';
import { collectQueryTargets, runActiveChecks } from './active/sqli.js';
import { discoverRelatedHosts } from './discovery/hosts.js';
import { inventoryHosts } from './discovery/inventory.js';
import { detectTechnologies } from './cve/detect.js';
import { loadCveLibrary, matchCves } from './cve/library.js';
import { lookupComponents } from './cve/nvd-products.js';
import { WP_PROBES, analyzeWordPress, looksLikeWordPress } from './analyze/wordpress.js';
import { crawlSite } from './crawl/crawl.js';
import { analyzeLogic } from './crawl/logic.js';
import { gradeTls } from './analyze/tls-grade.js';

export const CHECK_GROUPS = [
  'headers',
  'tls',
  'cookies',
  'paths',
  'discovery',
  'ports',
  'secrets',
  'cors',
  'info',
  'assets',
  'email',
  'wordpress',
  'cve',
  'crawl',
  'related',
  'data',
  'active'
];

const TEMPLATE_DIR = fileURLToPath(new URL('../templates/', import.meta.url));

/**
 * Run tasks with a concurrency cap, keeping result order.
 * @template T, R
 * @param {T[]} items
 * @param {number} limit
 * @param {(item: T, index: number) => Promise<R>} task
 * @returns {Promise<R[]>}
 */
async function mapLimit(items, limit, task) {
  const results = new Array(items.length);
  let cursor = 0;
  const workers = new Array(Math.min(limit, items.length || 1)).fill(0).map(async () => {
    for (;;) {
      const index = cursor;
      cursor += 1;
      if (index >= items.length) return;
      results[index] = await task(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

/**
 * @param {string} host
 * @returns {boolean}
 */
function isIpLiteral(host) {
  const bare = String(host || '').replace(/^\[|\]$/g, '');
  return Boolean(parseIPv4(bare) || parseIPv6(bare));
}

/**
 * @param {string} id
 * @param {string[]} only
 * @param {string[]} skip
 * @returns {boolean}
 */
function groupEnabled(id, only, skip) {
  if (skip.includes(id)) return false;
  if (only.length) return only.includes(id);
  return true;
}

/**
 * @typedef {Object} ScanOptions
 * @property {boolean} [allowPrivate]
 * @property {number} [timeoutMs]
 * @property {number} [requestsPerSecond]
 * @property {number} [concurrency]
 * @property {string[]} [only]
 * @property {string[]} [skip]
 * @property {boolean} [dns]
 * @property {boolean} [probePaths]
 * @property {boolean} [probePorts]
 * @property {boolean} [discover]
 * @property {{enabled: boolean, authorizedFor: string}} [active]
 * @property {number} [maxScripts]
 * @property {(message: string) => void} [onProgress]
 * @property {typeof fetch} [fetchImpl]
 * @property {string} [cveCachePath] NVD product cache to read and write, instead of ~/.cache/mirsad
 * @property {number} [cveCacheTtlMs] how long a cached NVD answer counts as fresh
 */

/**
 * @param {string} input
 * @param {ScanOptions} [options]
 */
export async function scan(input, options = {}) {
  const {
    allowPrivate = false,
    timeoutMs = 12000,
    requestsPerSecond = 4,
    concurrency = 3,
    only = [],
    skip = [],
    dns = true,
    probePaths = true,
    probePorts: doPorts = true,
    discover = true,
    cve = true,
    cveLive = true,
    cveMaxQueries = 8,
    cveCachePath = null,
    cveCacheTtlMs = null,
    crawl = true,
    related = null,
    maxCrawlPages = 10,
    active = null,
    maxScripts = 6,
    onProgress = () => {},
    fetchImpl = globalThis.fetch
  } = options;

  const startedAt = new Date();
  const target = normalizeTarget(input, { allowPrivate });
  const limiter = createLimiter({ requestsPerSecond, concurrency });
  /** @type {string[]} */
  const notes = [...target.warnings];
  /** @type {import('./core/findings.js').RawFinding[]} */
  const raw = [];
  /** @type {{grade: string, reasons: string[]}|null} */
  let tlsGrade = null;
  /** @type {{endpoints: any[], risks: any[], stats: any}|null} */
  let logicMap = null;
  /** @type {{technology: string, label: string, version: string|null, evidence: string}[]} */
  let detectedTech = [];
  /** @type {any} */
  let relatedReport = null;
  /** @type {{items: any[], vulnerable: any[], meta: any}|null} */
  let cveLiveReport = null;
  const wants = (group) => groupEnabled(group, only, skip);

  // The active module is gated twice: once here and once in the CLI. A library
  // caller that forgets the flag does not get the module either.
  if (active?.enabled && String(active.authorizedFor || '').toLowerCase() !== target.hostname.toLowerCase()) {
    throw new TargetError(
      'الفحص النشط محتاج تفويض صريح للنطاق نفسه. القيمة اللي اتبعتت (' +
        (active.authorizedFor || 'فاضية') +
        ') مش مطابقة للنطاق (' +
        target.hostname +
        ').'
    );
  }

  // ---- target resolution ------------------------------------------------
  if (dns) {
    const resolved = await checkResolvedAddresses(target.hostname);
    if (resolved.blocked.length && !allowPrivate) {
      throw new TargetError(
        'النطاق ' +
          target.hostname +
          ' بيشاور على عنوان داخلي (' +
          resolved.blocked.join(', ') +
          '). الفحص اتمنع. لو الموقع ملكك استخدم --allow-private.'
      );
    }
    if (!resolved.addresses.length) {
      notes.push('تعذر تحويل اسم النطاق إلى عنوان IP من جهازك. الفحص هيكمّل بالمحاولة المباشرة.');
    }
  }

  const base = target.origin + '/';

  // ---- templates --------------------------------------------------------
  const loadedTemplates = await loadTemplates(TEMPLATE_DIR);
  for (const failure of loadedTemplates.errors) {
    notes.push('قالب مرفوض (' + failure.file + '): ' + failure.errors.join('؛ '));
  }
  const fullCatalog = { ...catalog, ...loadedTemplates.catalog };

  // ---- main page --------------------------------------------------------
  onProgress('جاري قراءة الصفحة الرئيسية…');
  let page = null;
  try {
    page = await limiter.run(() =>
      safeFetch(base, {
        timeoutMs,
        maxBytes: 2 * 1024 * 1024,
        headers: { origin: PROBE_ORIGIN },
        fetchImpl
      })
    );
  } catch (error) {
    if (error instanceof HttpError) {
      notes.push('تعذر قراءة الصفحة الرئيسية: ' + error.message);
    } else {
      throw error;
    }
  }

  if (page?.blockedRedirect) {
    notes.push(
      'الموقع حاول يحوّلك لدومين تاني (' + page.blockedRedirect + '). التحويل مش اتبعت، لأن الفحص بيفضل على نفس النطاق.'
    );
  }

  const finalUrl = page?.finalUrl || base;
  const resources = page?.body ? extractResources(page.body, finalUrl) : null;

  // ---- header, cookie, CORS, info, asset checks -------------------------
  if (page) {
    if (wants('headers')) raw.push(...analyzeHeaders(page.headers, { html: page.body }));
    if (wants('cookies')) {
      const cookies = /** @type {string[]} */ (page.headers['set-cookie'] || []);
      raw.push(...analyzeCookies(cookies));
    }
    if (wants('cors')) {
      raw.push(
        ...analyzeCors(page.headers, {
          requestOrigin: PROBE_ORIGIN,
          contentType: String(page.headers['content-type'] || ''),
          path: new URL(finalUrl).pathname
        })
      );
    }
    if (wants('info')) raw.push(...analyzeInfoDisclosure(page.headers, { resources, notFoundBody: null }));
    if (wants('assets') && resources) raw.push(...analyzeAssets(resources, finalUrl));
    if (wants('paths')) raw.push(...analyzeDirectoryListing(page.body));
  }

  // ---- HTTP to HTTPS ----------------------------------------------------
  if (wants('headers') && target.protocol === 'https') {
    onProgress('جاري اختبار تحويل HTTP إلى HTTPS…');
    const httpUrl = 'http://' + target.host + '/';
    try {
      const plain = await limiter.run(() =>
        safeFetch(httpUrl, { timeoutMs: Math.min(timeoutMs, 8000), maxBytes: 4096, fetchImpl })
      );
      // The question is what the plain-HTTP listener does with its first reply.
      // safeFetch follows same-host redirects, so the final status can be 200
      // even when the first hop was a clean 301 to https.
      const firstHop = plain.redirects?.[0];
      raw.push(
        ...analyzeHttpsRedirect({
          httpStatus: firstHop ? firstHop.status : plain.status,
          httpLocation: firstHop ? firstHop.to : /** @type {string} */ (plain.headers.location || ''),
          error: null
        })
      );
    } catch {
      raw.push(...analyzeHttpsRedirect({ httpStatus: null, httpLocation: null, error: 'no http listener' }));
    }
  }

  // ---- TLS --------------------------------------------------------------
  if (wants('tls') && target.protocol === 'https') {
    onProgress('جاري فحص الشهادة وبروتوكولات TLS…');
    const tls = await probeTls({ host: target.hostname, port: target.port || 443, timeoutMs: Math.min(timeoutMs, 10000) });
    const pageCameOverHttps = Boolean(page && page.status >= 200 && page.status < 400 && target.protocol === 'https');
    if (!tls.ok && pageCameOverHttps) {
      // The page itself was fetched over HTTPS, so "HTTPS unavailable" would be
      // false: a raw socket can be refused while the HTTP client succeeds.
      notes.push(
        'تعذر فتح اتصال TLS خام للسيرفر (' + cleanText(tls.error || 'خطأ') + ')، مع إن الصفحة نفسها اتحمّلت على HTTPS. مفيش نتيجة TLS في التقرير، والسبب غالباً إن الاتصال بيتقفل قبل المصافحة.'
      );
    } else {
      raw.push(...analyzeTls(tls));
    }
    tlsGrade = tls.ok ? gradeTls(tls) : null;
    if (tls.ok && tls.cert?.issuer) {
      notes.push(
        'الشهادة صادرة من: ' + cleanText(tls.cert.issuer) + '، وتنتهي في ' + cleanText(tls.cert.validTo) + '.'
      );
    }
  }

  // ---- ports ------------------------------------------------------------
  if (wants('ports') && doPorts) {
    onProgress('جاري فحص المنافذ الشائعة…');
    try {
      const portResult = await probePorts(target.hostname, { timeoutMs: Math.min(3000, timeoutMs) });
      for (const result of portResult.results) {
        if (!result.open || result.severity === 'info') continue;
        raw.push(
          finding(
            result.severity === 'high' ? 'ports.open.high-risk' : 'ports.open.other',
            'المنفذ ' + result.port + ' (' + result.service + ') مفتوح',
            { port: result.port, service: result.service },
            /** @type {any} */ (result.severity)
          )
        );
      }
      notes.push(
        'فحص المنافذ اشتغل على ' + portResult.results.length + ' منفذ شائع، و' + portResult.openPorts + ' منهم مفتوح. ده مش بديل عن nmap.'
      );
    } catch (error) {
      notes.push('تعذر فحص المنافذ: ' + (error instanceof Error ? error.message : 'خطأ غير معروف'));
    }
  }

  // ---- robots.txt, then path probing ------------------------------------
  /** @type {import('./core/robots.js').RobotsPolicy} */
  let robots = emptyRobotsPolicy('لم يتم قراءة robots.txt');
  /** @type {{status: number, body: string|null, bytes: number}|null} */
  let baseline = null;
  let robotsSkipped = 0;

  if (wants('paths') || wants('discovery') || wants('crawl')) {
    onProgress('جاري قراءة robots.txt…');
    try {
      const robotsResponse = await limiter.run(() =>
        safeFetch(base + 'robots.txt', { timeoutMs: Math.min(timeoutMs, 8000), maxBytes: 64 * 1024, fetchImpl })
      );
      if (robotsResponse.status === 200 && robotsResponse.body) {
        robots = parseRobots(robotsResponse.body);
      } else {
        robots = emptyRobotsPolicy('robots.txt غير موجود (' + robotsResponse.status + ')');
      }
    } catch {
      robots = emptyRobotsPolicy('robots.txt غير موجود');
    }

    onProgress('جاري تجهيز خط الأساس للمسارات…');
    try {
      const missing = await limiter.run(() =>
        safeFetch(base + 'mirsad-nonexistent-' + Math.random().toString(16).slice(2, 10), {
          timeoutMs: Math.min(timeoutMs, 8000),
          maxBytes: 256 * 1024,
          fetchImpl
        })
      );
      baseline = { status: missing.status, body: missing.body, bytes: missing.bytes };
    } catch {
      baseline = null;
    }
  }

  if (wants('paths') && probePaths) {
    onProgress('جاري فحص المسارات المكشوفة…');
    /** @type {typeof PATH_PROBES} */
    const allowedProbes = [];
    for (const probe of PATH_PROBES) {
      if (!isPathAllowed(robots, probe.path).allowed) {
        robotsSkipped += 1;
        continue;
      }
      allowedProbes.push(probe);
    }

    const results = await mapLimit(allowedProbes, concurrency, async (probe) => {
      try {
        const response = await limiter.run(() =>
          safeFetch(base.replace(/\/$/, '') + probe.path, {
            timeoutMs: Math.min(timeoutMs, 8000),
            maxBytes: 256 * 1024,
            fetchImpl
          })
        );
        return {
          probe,
          status: response.status,
          contentType: String(response.headers['content-type'] || ''),
          body: response.body,
          bytes: response.bytes,
          error: null,
          skippedByRobots: false
        };
      } catch {
        return {
          probe,
          status: 0,
          contentType: '',
          body: null,
          bytes: 0,
          error: 'request failed',
          skippedByRobots: false
        };
      }
    });

    raw.push(...analyzePaths(results, baseline));

    // Source maps for the scripts we saw on the page.
    if (resources && resources.scriptUrls.length) {
      const mapUrls = [];
      for (const scriptUrl of resources.scriptUrls) {
        if (!scriptUrl.startsWith(target.origin)) continue;
        if (!/\.m?js(\?|$)/.test(scriptUrl)) continue;
        mapUrls.push(scriptUrl.replace(/\?.*$/, '') + '.map');
      }
      if (mapUrls.length) {
        onProgress('جاري فحص ملفات source map…');
        raw.push(
          ...(await analyzeSourceMaps(mapUrls, async (url) => {
            const response = await limiter.run(() =>
              safeFetch(url, { timeoutMs: Math.min(timeoutMs, 8000), maxBytes: 512 * 1024, fetchImpl })
            );
            return {
              status: response.status,
              contentType: String(response.headers['content-type'] || ''),
              body: response.body,
              bytes: response.bytes
            };
          }))
        );
      }
    }
  }

  // ---- templates --------------------------------------------------------
  if (wants('paths') && loadedTemplates.templates.length) {
    onProgress('جاري تشغيل القوالب…');
    const templateRun = await runTemplates(loadedTemplates.templates, {
      origin: target.origin,
      limiter,
      robots,
      baseline,
      timeoutMs: Math.min(timeoutMs, 10000),
      fetchImpl,
      onProgress
    });
    raw.push(...templateRun.findings);
    robotsSkipped += templateRun.skippedByRobots;
    for (const error of templateRun.errors) notes.push('قالب فشل: ' + error);
  }

  if (robotsSkipped > 0) {
    notes.push('تم تخطي ' + robotsSkipped + ' مسار لأن robots.txt بيمنع الزحف عليه. الأداة بتحترم الملف ده.');
  }

  // ---- content discovery ------------------------------------------------
  if (wants('discovery') && discover) {
    onProgress('جاري فحص مسارات إضافية من القايمة المدمجة…');
    try {
      const wordlist = await loadWordlist();
      const discovery = await discoverPaths({
        origin: target.origin,
        wordlist,
        limiter,
        robots,
        baseline,
        timeoutMs: Math.min(timeoutMs, 8000),
        fetchImpl,
        onProgress: (done, total) => onProgress('مسارات: ' + done + '/' + total)
      });

      const alreadyReported = new Set(
        raw.filter((item) => item.params && typeof item.params.path === 'string').map((item) => item.params.path)
      );
      for (const hit of discovery.found) {
        if (alreadyReported.has(hit.path)) continue;
        raw.push(
          finding(
            hit.severity === 'info' ? 'discovery.path.found' : 'discovery.path.sensitive',
            cleanText(hit.path) + ' رجّع ' + hit.status,
            { path: cleanText(hit.path), status: hit.status },
            /** @type {any} */ (hit.severity)
          )
        );
      }

      if (discovery.wafStopped) {
        raw.push(finding('discovery.waf-stopped', 'الفحص توقف بعد ردود منع متتالية.', {}));
        notes.push('فحص المسارات توقف مبكراً لأن الموقع رد بمنع متكرر (WAF محتمل).');
      }

      notes.push(
        'فحص المسارات: ' +
          discovery.requests +
          ' طلب من قايمة ' +
          wordlist.length +
          ' مسار، و' +
          discovery.found.length +
          ' مسار موجود.'
      );
    } catch (error) {
      notes.push('تعذر فحص المسارات الإضافية: ' + (error instanceof Error ? error.message : 'خطأ غير معروف'));
    }
  }

  // ---- related hosts (passive discovery) -------------------------------
  if (wants('related') && related?.enabled) {
    onProgress('جاري البحث عن نطاقات مرتبطة من مصادر سلبية…');
    // Scoped to the target's own name, not the registrable domain: on shared
    // hosting the apex belongs to the provider, and listing the provider's
    // other customers would be both useless and wrong.
    const apex = target.hostname.replace(/^www\./, '');
    try {
      const discovery = await discoverRelatedHosts(apex, { fetchImpl, timeoutMs: 30000, maxHosts: 200 });
      const candidates = discovery.hosts.filter(
        (entry) => entry.host !== apex && entry.host !== 'www.' + apex
      );

      const observations = await inventoryHosts(candidates, {
        limiter,
        contact: Boolean(related.scan),
        maxContact: Math.min(20, Math.max(1, Number(related.maxHosts) || 5)),
        timeoutMs: Math.min(timeoutMs, 8000),
        fetchImpl,
        onProgress,
        scanHost: related.scan
          ? async (host) => {
              const nested = await scan('https://' + host + '/', {
                allowPrivate,
                timeoutMs: Math.min(timeoutMs, 10000),
                requestsPerSecond,
                concurrency: 2,
                only: ['headers', 'tls', 'cookies', 'cors', 'info'],
                dns: true,
                probePaths: false,
                probePorts: false,
                discover: false,
                crawl: false,
                cve: false,
                related: null,
                active: null,
                fetchImpl
              });
              return nested.findings.map((item) => ({
                id: item.id,
                evidence: host + ' — ' + item.evidence,
                params: {}
              }));
            }
          : undefined
      });

      relatedReport = {
        domain: apex,
        hosts: observations,
        sources: discovery.sources,
        truncated: discovery.truncated,
        scanned: Boolean(related.scan)
      };

      const okSources = discovery.sources.filter((source) => source.ok);
      notes.push(
        'النطاقات المرتبطة: ' +
          candidates.length +
          ' اسم من ' +
          (okSources.length ? okSources.map((source) => source.name).join(' و ') : 'مصادر سلبية') +
          (okSources.length ? '' : ' (المصادر مش متاحة الآن)') +
          '. ' +
          (related.scan
            ? 'اتزار ' + observations.filter((item) => item.status !== 'لم يتم الاتصال').length + ' نطاق.'
            : 'الجرد من غير أي اتصال بالنطاقات.')
      );
    } catch (error) {
      notes.push('تعذر البحث عن النطاقات المرتبطة: ' + (error instanceof Error ? error.message : 'خطأ غير معروف'));
    }
  }

  // ---- technology detection, WordPress, CVE matching -------------------
  detectedTech = detectTechnologies({
    headers: page?.headers || {},
    html: page?.body || '',
    resources,
    scriptUrls: resources?.scriptUrls || []
  });

  /** @type {{slug: string, body: string}[]} */
  const pluginReadmes = [];

  if (wants('wordpress') && looksLikeWordPress(detectedTech)) {
    onProgress('جاري فحص نقاط WordPress المعروفة…');
    const wpResults = await mapLimit(WP_PROBES, concurrency, async (probe) => {
      if (!isPathAllowed(robots, probe.path).allowed) return null;
      try {
        const response = await limiter.run(() =>
          safeFetch(base.replace(/\/$/, '') + probe.path, {
            timeoutMs: Math.min(timeoutMs, 8000),
            maxBytes: 128 * 1024,
            fetchImpl
          })
        );
        return {
          probe,
          status: response.status,
          contentType: String(response.headers['content-type'] || ''),
          body: response.body
        };
      } catch {
        return { probe, status: 0, contentType: '', body: null };
      }
    });

    const version = detectedTech.find((item) => item.technology === 'wordpress')?.version || null;
    raw.push(...analyzeWordPress(wpResults.filter(Boolean), { version }));

    // Plugin versions, only for plugins the library knows about.
    const pluginSlugs = ['wp-file-manager'];
    for (const slug of pluginSlugs) {
      const readmePath = '/wp-content/plugins/' + slug + '/readme.txt';
      if (!isPathAllowed(robots, readmePath).allowed) continue;
      try {
        const response = await limiter.run(() =>
          safeFetch(base.replace(/\/$/, '') + readmePath, {
            timeoutMs: Math.min(timeoutMs, 8000),
            maxBytes: 64 * 1024,
            fetchImpl
          })
        );
        if (response.status === 200 && response.body && /Stable tag:/i.test(response.body)) {
          pluginReadmes.push({ slug, body: response.body });
        }
      } catch {
        /* a plugin that cannot be read is not a finding */
      }
    }
    if (pluginReadmes.length) {
      detectedTech = detectTechnologies({
        headers: page?.headers || {},
        html: page?.body || '',
        resources,
        scriptUrls: resources?.scriptUrls || [],
        pluginReadmes
      });
    }
  }

  if (wants('cve') && cve) {
    const library = await loadCveLibrary();
    const match = matchCves(detectedTech, library.entries);
    if (match.findings.length) {
      raw.push(...match.findings);
      Object.assign(fullCatalog, match.catalog);
    }
    const versioned = detectedTech.filter((item) => item.version).length;
    notes.push(
      'مكتبة CVE: ' +
        library.count +
        ' مدخل مفحوص مقابل ' +
        versioned +
        ' تقنية بإصدار مقروء. ' +
        (match.matched.length ? 'اتطابق ' + match.matched.length + ' ثغرة.' : 'مفيش تطابق.')
    );
    if (detectedTech.length && !versioned) {
      notes.push('التقنيات اتعرّفت لكن الإصدارات مش مقروءة، فمفيش مطابقة CVE. ده متوقع على المواقع اللي بتخفي إصداراتها.');
    }

    if (cveLive && versioned) {
      onProgress('سؤال قاعدة NVD عن إصدارات المكونات…');
      try {
        cveLiveReport = await lookupComponents(detectedTech, {
          fetchImpl,
          maxQueries: cveMaxQueries,
          ...(cveCachePath ? { cachePath: cveCachePath } : {}),
          ...(cveCacheTtlMs ? { ttlMs: cveCacheTtlMs } : {})
        });
        const meta = cveLiveReport.meta;
        const found = cveLiveReport.vulnerable.length;
        notes.push(
          'NVD: ' +
            meta.checked +
            ' مكوّن بإصدار مقروء، ' +
            found +
            ' منهم ليهم ثغرات معروفة. ' +
            (meta.source === 'live'
              ? 'البيانات جايّة من NVD الآن.'
              : meta.source === 'cache'
                ? 'البيانات من كاش محلي بتاريخ ' + (meta.cacheDate || 'غير معروف') + '.'
                : 'مفيش بيانات NVD متاحة، والفحص كمّل من غيرها.')
        );
        if (meta.failed) notes.push('NVD رفض ' + meta.failed + ' طلب (حد المعدل أو الشبكة)، واتستخدم الكاش لو موجود.');
        if (meta.skipped) notes.push('اتخطّى ' + meta.skipped + ' مكوّن عشان ما نعديش حد الطلبات.');
      } catch (error) {
        notes.push('سؤال NVD وقع: ' + (error?.message || error) + '. الفحص كمّل من غير بيانات NVD.');
      }
    }
  }

  // ---- crawl and business-logic map ------------------------------------
  if (wants('crawl') && crawl) {
    onProgress('جاري زحف الموقع ورسم خريطة النقاط…');
    try {
      const crawled = await crawlSite({
        origin: target.origin,
        limiter,
        robots,
        maxPages: maxCrawlPages,
        maxDepth: 2,
        timeoutMs: Math.min(timeoutMs, 10000),
        fetchImpl,
        onProgress
      });
      logicMap = analyzeLogic(crawled.pages);
      notes.push(
        'الزحف: ' +
          crawled.pages.length +
          ' صفحة، ' +
          logicMap.stats.forms +
          ' فورم، ' +
          logicMap.stats.links +
          ' رابط. الخريطة دي أسئلة للمراجعة اليدوية، مش نتائج.'
      );
      if (crawled.skippedByRobots) {
        notes.push('الزحف تخطى ' + crawled.skippedByRobots + ' رابط لأن robots.txt بيمنعها.');
      }
      if (crawled.truncated) {
        notes.push('الزحف وقف عند حد ' + maxCrawlPages + ' صفحة. ده حد الأداة مش حد الموقع.');
      }
    } catch (error) {
      notes.push('تعذر الزحف: ' + (error instanceof Error ? error.message : 'خطأ غير معروف'));
    }
  }

  // ---- shipped JavaScript: secrets, and what the bundle says about admin --
  //
  // One fetch serves both checks: the same public files are read once for keys
  // and once for admin routes and administrative call names.
  if (wants('secrets') || wants('discovery') || wants('data')) {
    const needSecrets = wants('secrets');
    if (needSecrets) onProgress('جاري فحص ملفات الجافاسكريبت بحثاً عن مفاتيح…');
    /** @type {import('./analyze/secrets.js').SecretHit[]} */
    const hits = [];
    /** @type {{label: string, body: string}[]} */
    const inlineBodies = (resources?.inlineScripts || []).map((body) => ({
      label: stripQuery(finalUrl) + ' (سكربت مدمج)',
      body
    }));
    if (needSecrets) {
      for (const inline of inlineBodies) {
        hits.push(...scanSecrets(inline.body, { source: inline.label, generic: false }));
      }
    }
    const bundles = (resources?.scriptUrls || [])
      .filter((url) => url.startsWith(target.origin))
      .slice(0, maxScripts);

    /** @type {{label: string, body: string}[]} */
    const loadedBundles = [];
    for (const bundleUrl of bundles) {
      try {
        const response = await limiter.run(() =>
          safeFetch(bundleUrl, { timeoutMs: Math.min(timeoutMs, 10000), maxBytes: 512 * 1024, fetchImpl })
        );
        if (!response.body) continue;
        const label = stripQuery(bundleUrl);
        loadedBundles.push({ label, body: response.body });
        if (needSecrets) hits.push(...scanSecrets(response.body, { source: label }));
      } catch {
        notes.push('تعذر تحميل ' + stripQuery(bundleUrl) + ' لفحص المفاتيح.');
      }
    }
    if (needSecrets) raw.push(...analyzeSecrets(hits));
    if (wants('discovery')) {
      for (const bundle of [...inlineBodies, ...loadedBundles]) {
        raw.push(...scanAdminSurface(bundle.body, bundle.label));
      }
    }

    // ---- the data store behind the bundle -------------------------------
    //
    // A publishable key is public by design; the question is what the server
    // lets an anonymous caller read with it. Counts only, no rows, no session.
    if (wants('data')) {
      const bundleText = [...inlineBodies, ...loadedBundles].map((bundle) => bundle.body).join('\n');
      const store = findDataStore(bundleText);
      if (store) {
        onProgress('جاري فحص قراءة قاعدة البيانات بالمفتاح العام…');
        try {
          const probe = await probeAnonRead(store, {
            names: findTableNames(bundleText),
            request: async (url, init) => {
              const response = await limiter.run(() =>
                safeFetch(url, {
                  timeoutMs: Math.min(timeoutMs, 10000),
                  maxBytes: 256 * 1024,
                  headers: init.headers,
                  fetchImpl
                })
              );
              return { status: response.status, headers: response.headers, body: response.body };
            }
          });
          raw.push(...analyzeDatastore(probe));
          notes.push(
            'قاعدة البيانات: اتسأل عن ' +
              probe.checked +
              ' جدول بالمفتاح العام من غير تسجيل دخول، و' +
              probe.readable.length +
              ' منهم بيرد بقراءة.'
          );
        } catch (error) {
          notes.push('تعذر فحص قراءة قاعدة البيانات: ' + (error instanceof Error ? error.message : 'خطأ غير معروف'));
        }
      }
    }
  }

  // ---- email and domain posture ----------------------------------------
  if (wants('email') && !isIpLiteral(target.hostname)) {
    onProgress('جاري فحص SPF و DMARC و DKIM و DNSSEC…');
    const registrable = target.hostname.replace(/^www\./, '');
    try {
      const records = await collectEmailRecords(registrable, { fetchImpl });
      // A hostname under a hosting platform (workers.dev, vercel.app, deed.page
      // …) has a DNS zone the owner cannot edit. Saying "SPF missing" there is
      // a finding nobody can close, so the report names the real situation.
      records.platform = platformFor(registrable);
      // A host under a shared zone (shop.example.com, or anything on a hosting
      // provider's domain) cannot publish SPF or DMARC for itself. If the zone
      // above it already has them, that is a note, not a finding against this
      // owner.
      const labels = registrable.split('.');
      if (labels.length >= 3 && (records.spf.records.length === 0 || records.dmarc.records.length === 0)) {
        const parentDomain = labels.slice(1).join('.');
        try {
          const parentRecords = await collectEmailRecords(parentDomain, { fetchImpl });
          records.parent = { domain: parentDomain, spf: parentRecords.spf, dmarc: parentRecords.dmarc };
        } catch {
          /* the parent is a nice-to-have */
        }
      }
      raw.push(...analyzeEmail(records));
    } catch (error) {
      notes.push('تعذر فحص سجلات البريد: ' + (error instanceof Error ? error.message : 'خطأ غير معروف'));
    }
  }

  // ---- active module (gated) -------------------------------------------
  if (wants('active') && active?.enabled) {
    onProgress('جاري الفحص النشط (كشف فقط)…');
    const targets = collectQueryTargets(page?.body || '', finalUrl, { limit: 3, maxParams: 2 });
    const result = await runActiveChecks({ targets, limiter, timeoutMs, fetchImpl, onProgress });
    raw.push(...result.findings);
    raw.push(
      finding('active.summary', 'تم فحص ' + result.parametersTested + ' معامل.', {
        parameters: result.parametersTested
      })
    );
    notes.push(...result.notes);
    notes.push(
      'الفحص النشط شغّل ' + result.requests + ' طلب إضافي على معاملات موجودة في الموقع. النتائج احتمالية ومحتاجة تأكيد يدوي.'
    );
  }

  const findings = sortFindings(materializeAll(raw, fullCatalog));
  const finishedAt = new Date();
  const counts = countBySeverity(findings);
  const { score, grade } = scoreFindings(findings);

  return {
    meta: {
      target: target.url.toString(),
      host: target.hostname,
      finalUrl,
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt.getTime() - startedAt.getTime(),
      requests: limiter.stats.requests,
      failedRequests: limiter.stats.failures,
      requestsPerSecond: limiter.requestsPerSecond,
      version: VERSION,
      activeModule: Boolean(active?.enabled),
      templates: loadedTemplates.templates.length,
      crawlPages: logicMap?.stats?.pages || 0
    },
    summary: { counts, score, grade, total: findings.length, tlsGrade },
    findings,
    notes,
    logic: logicMap,
    related: relatedReport,
    detected: detectedTech,
    cveLive: cveLiveReport,
    robots: { fetched: robots.fetched, error: robots.error, skippedPaths: robotsSkipped }
  };
}
