// Command runner: banner, scan, files, summary, exit code.

import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';
import { createInterface } from 'node:readline/promises';
import { parseArgs, USAGE } from './args.js';
import { VERSION } from '../version.js';
import { scan, CHECK_GROUPS } from '../scan.js';
import { renderHtmlReport } from '../report/html.js';
import { renderJsonReport } from '../report/json.js';
import { renderTerminalSummary, supportsColor } from '../report/terminal.js';
import { catalog, CATEGORIES } from '../content/index.js';
import { loadTemplates } from '../templates/engine.js';
import { renderSarif } from '../report/sarif.js';
import { renderCsv } from '../report/csv.js';
import { fetchNvdCve, loadKev } from '../cve/nvd.js';
import { loadCveLibrary } from '../cve/library.js';
import { SEVERITY_AR, severityRank } from '../core/severity.js';
import { TargetError } from '../core/net-address.js';

export { VERSION };

const BANNER_AR = [
  '',
  '  مِرصاد ' + VERSION + ' — فاحص أمني للمواقع. قراءة فقط.',
  '',
  '  افحص المواقع اللي بتملكها أو عندك إذن كتابي بفحصها بس.',
  '  الأداة دي بتقرا ترويسات ومسارات عامة. مفيش حقن، ولا تخريب،',
  '  ولا محاولة دخول، ولا أي طلب بيعدّل حاجة في الموقع.',
  '  المسؤولية القانونية على من يشغّل الفحص.',
  ''
];

const BANNER_EN = [
  '',
  '  mirsad ' + VERSION + ' — read-only web security auditor.',
  '',
  '  Scan only sites you own or have written permission to test.',
  '  No injection, no brute force, no exploitation, no state change.',
  ''
];

/**
 * @param {{lang?: string, quiet?: boolean, color?: boolean}} options
 * @param {NodeJS.WriteStream} stream
 */
function printBanner(options, stream) {
  if (options.quiet) return;
  const lines = options.lang === 'en' ? BANNER_EN : BANNER_AR;
  stream.write(lines.join('\n') + '\n');
}

/**
 * @param {string} target
 * @returns {string}
 */
function defaultReportName(target) {
  let host = 'site';
  try {
    host = new URL(target.includes('://') ? target : 'https://' + target).hostname.replace(/[^a-z0-9.-]/gi, '-');
  } catch {
    /* keep the fallback */
  }
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  return 'mirsad-report-' + host + '-' + stamp + '.html';
}

/**
 * @param {string} text
 * @param {NodeJS.WriteStream} stream
 */
function printProgress(text, stream) {
  if (!stream.isTTY) return;
  stream.write('\r\x1b[2K  \x1b[2m' + text + '\x1b[0m');
}

/**
 * @param {string[]} argv
 * @param {{stdout?: NodeJS.WriteStream, stderr?: NodeJS.WriteStream}} [streams]
 * @returns {Promise<number>}
 */
export async function run(argv, streams = {}) {
  const stdout = streams.stdout || process.stdout;
  const stderr = streams.stderr || process.stderr;
  const parsed = parseArgs(argv);
  const color = parsed.options.color && supportsColor(stdout);

  if (parsed.command === 'help') {
    stdout.write(USAGE);
    return 0;
  }

  if (parsed.command === 'version') {
    stdout.write('mirsad ' + VERSION + '\n');
    return 0;
  }

  if (parsed.command === 'checks') {
    const loaded = await loadTemplates(fileURLToPath(new URL('../../templates/', import.meta.url)));
    const templateCatalog = loaded.catalog;
    const byCategory = new Map();
    for (const [id, entry] of Object.entries({ ...catalog, ...templateCatalog })) {
      const category = entry.category || 'other';
      if (!byCategory.has(category)) byCategory.set(category, []);
      byCategory.get(category).push({ id, entry });
    }
    stdout.write(
      '\n  الفحوص المتاحة في مِرصاد ' +
        VERSION +
        ': ' +
        (Object.keys(catalog).length + Object.keys(templateCatalog).length) +
        ' (' +
        Object.keys(catalog).length +
        ' مدمج + ' +
        Object.keys(templateCatalog).length +
        ' قالب)\n\n'
    );
    for (const [category, items] of byCategory) {
      stdout.write('  ' + (CATEGORIES[category] || category) + '\n');
      for (const item of items.sort((a, b) => severityRank(a.entry.severity) - severityRank(b.entry.severity))) {
        const label = SEVERITY_AR[item.entry.severity] || item.entry.severity;
        stdout.write('    [' + label + '] ' + item.id + ' — ' + item.entry.title + '\n');
      }
      stdout.write('\n');
    }
    return 0;
  }

  if (parsed.command === 'coverage') {
    const file = fileURLToPath(new URL('../../docs/coverage.json', import.meta.url));
    let data;
    try {
      data = JSON.parse(await readFile(file, 'utf8'));
    } catch {
      stderr.write('  مفيش ملف تغطية. شغّل: npm run coverage\n');
      return 2;
    }
    const statusAr = { covered: 'مغطى', partial: 'جزئي', 'not-covered': 'غير مغطى', 'out-of-scope': 'خارج النطاق' };
    const counts = { covered: 0, partial: 0, 'not-covered': 0, 'out-of-scope': 0 };
    const groups = new Map();
    for (const item of data.items || []) {
      counts[item.status] = (counts[item.status] || 0) + 1;
      if (!groups.has(item.group)) groups.set(item.group, { covered: 0, partial: 0, 'not-covered': 0, 'out-of-scope': 0, n: 0 });
      const row = groups.get(item.group);
      row.n += 1;
      row[item.status] += 1;
    }
    stdout.write('\n  تغطية ' + (data.standards?.wstg || 'WSTG') + ' — ' + (data.items || []).length + ' بند\n\n');
    for (const [group, row] of groups) {
      stdout.write(
        '  ' +
          group.padEnd(14) +
          String(row.n).padStart(3) +
          ' بند — مغطى ' +
          row.covered +
          '، جزئي ' +
          row.partial +
          '، غير مغطى ' +
          row['not-covered'] +
          '، خارج النطاق ' +
          row['out-of-scope'] +
          '\n'
      );
    }
    stdout.write(
      '\n  الإجمالي: ' +
        Object.entries(counts)
          .map(([status, n]) => statusAr[status] + ' ' + n)
          .join('، ') +
        '\n'
    );
    stdout.write('  التفاصيل الكاملة، والسبب في كل بند مستثنى: docs/owasp-coverage.md\n\n');
    return 0;
  }

  if (parsed.command === 'cve') {
    const cveId = String(parsed.target || '').toUpperCase();
    if (parsed.errors.length) {
      for (const error of parsed.errors) stderr.write('  خطأ: ' + error + '\n');
      return 2;
    }
    const library = await loadCveLibrary();
    const known = library.entries.find((entry) => entry.id === cveId);
    try {
      const live = await fetchNvdCve(cveId);
      const kev = await loadKev().catch(() => ({ ids: new Set(), count: 0 }));
      if (!live) {
        stdout.write('\n  NVD مالاقاش ' + cveId + '.\n\n');
        return 1;
      }
      stdout.write('\n  ' + live.id + '\n');
      stdout.write('  الحالة: ' + (live.status || '؟') + ' — نُشرت: ' + (live.published || '؟') + '\n');
      stdout.write('  CVSS: ' + (live.cvss ?? '؟') + (kev.ids.has(live.id) ? '  ⚠ في CISA KEV (مستغلة فعلياً)' : '') + '\n');
      stdout.write('\n  ' + live.description + '\n');
      if (known) {
        stdout.write('\n  الشرح بالعربي: ' + known.explain_ar + '\n');
        stdout.write('  الخطر: ' + known.risk_ar + '\n');
        stdout.write('  الحل: ' + known.fix_ar + '\n');
        stdout.write('  الإصدارات المتأثرة: ' + JSON.stringify(known.ranges) + '\n');
      } else {
        stdout.write('\n  الثغرة دي مش في مكتبة مِرصاد. عايز تضيفها؟ حط رقمها في cve/watchlist.json مع الشرح العربي، وبعدين شغّل scripts/sync-cve.mjs\n');
      }
      if (live.references?.length) {
        stdout.write('\n  مراجع:\n');
        for (const reference of live.references) stdout.write('    ' + reference + '\n');
      }
      stdout.write('\n');
      return 0;
    } catch (error) {
      stderr.write('  تعذر الاستعلام: ' + (error instanceof Error ? error.message : 'خطأ غير معروف') + '\n');
      return 3;
    }
  }

  if (parsed.errors.length) {
    for (const error of parsed.errors) stderr.write('  خطأ: ' + error + '\n');
    stderr.write('\n' + USAGE);
    return 2;
  }

  printBanner(parsed.options, stderr);

  const unknownGroups = [...parsed.options.only, ...parsed.options.skip].filter(
    (group) => !CHECK_GROUPS.includes(group)
  );
  if (unknownGroups.length) {
    stderr.write('  خطأ: مجموعات غير معروفة: ' + unknownGroups.join(', ') + '\n');
    stderr.write('  المجموعات المتاحة: ' + CHECK_GROUPS.join(', ') + '\n');
    return 2;
  }

  // ---- active module gate ----------------------------------------------
  /** @type {{enabled: boolean, authorizedFor: string}|null} */
  let activeGate = null;
  if (parsed.options.active) {
    const host = String(parsed.options.authorizedFor || '').toLowerCase().replace(/^www\./, '');
    let targetHost = '';
    try {
      const raw = String(parsed.target || '');
      targetHost = new URL(raw.includes('://') ? raw : 'https://' + raw).hostname.toLowerCase().replace(/^www\./, '');
    } catch {
      targetHost = '';
    }

    if (!host || host !== targetHost) {
      stderr.write('\n  الفحص النشط اتوقف: قيمة --authorized-for لازم تطابق النطاق بالحرف.\n');
      stderr.write('  اللي اتبعت: ' + (host || 'فاضي') + ' — النطاق: ' + (targetHost || 'غير معروف') + '\n\n');
      return 2;
    }

    stderr.write(
      [
        '',
        '  الفحص النشط — كشف فقط، على النطاق: ' + targetHost,
        '',
        '  اللي هيحصل بالظبط:',
        '   • قراءة روابط الصفحة الرئيسية اللي فيها معاملات (بحد أقصى 6 معاملات).',
        '   • لكل معامل: علامة تنصيص واحدة، وزوج شرطين منطقيين (AND 1=1 / AND 1=2).',
        '   • قراءة الرد للبحث عن خطأ قاعدة بيانات جديد أو اختلاف في الصفحة.',
        '',
        '  اللي مش هيحصل: مفيش UNION، ولا أوامر مكدسة، ولا استخراج بيانات،',
        '  ولا كتابة، ولا محاولة تعديل أي حاجة. الطلبات كلها GET على نفس المعاملات.',
        ''
      ].join('\n')
    );

    if (!parsed.options.yes) {
      if (!stderr.isTTY || !process.stdin.isTTY) {
        stderr.write('  للتشغيل غير التفاعلي لازم تضيف --yes مع --authorized-for.\n\n');
        return 2;
      }
      const rl = createInterface({ input: process.stdin, output: stderr });
      const answer = await rl.question('  اكتب yes للمتابعة: ');
      rl.close();
      if (answer.trim().toLowerCase() !== 'yes') {
        stderr.write('  اتلغى.\n\n');
        return 2;
      }
    }

    activeGate = { enabled: true, authorizedFor: targetHost };
  }

  if (parsed.options.relatedScan) {
    stderr.write(
      [
        '',
        '  النطاقات المرتبطة: هيتعمل اتصال بأسماء ظهرت في سجلات عامة تحت نطاقك،',
        '  بحد أقصى ' + parsed.options.relatedMax + ' اسم، وفحص خفيف للترويسات والشهادة بس.',
        '  لو فيه نطاق مش بتاعك في السجلات، استخدم --related من غير --related-scan.',
        ''
      ].join('\n')
    );
  }

  let result;
  try {
    result = await scan(/** @type {string} */ (parsed.target), {
      allowPrivate: parsed.options.allowPrivate,
      timeoutMs: parsed.options.timeout * 1000,
      requestsPerSecond: parsed.options.rate,
      concurrency: parsed.options.concurrency,
      only: parsed.options.only,
      skip: parsed.options.skip,
      dns: parsed.options.dns,
      probePaths: parsed.options.paths,
      probePorts: parsed.options.ports,
      discover: parsed.options.discovery,
      crawl: parsed.options.crawl,
      cveLive: parsed.options.cveLive,
      cveMaxQueries: parsed.options.cveMaxQueries,
      related: parsed.options.related
        ? { enabled: true, scan: parsed.options.relatedScan, maxHosts: parsed.options.relatedMax }
        : null,
      cve: parsed.options.cve,
      only: parsed.options.only,
      skip: parsed.options.wp ? parsed.options.skip : [...parsed.options.skip, 'wordpress'],
      active: activeGate,
      onProgress: (message) => printProgress(message, stderr)
    });
  } catch (error) {
    if (stderr.isTTY) stderr.write('\r\x1b[2K');
    if (error instanceof TargetError) {
      stderr.write('\n  خطأ في الهدف: ' + error.message + '\n\n');
      return 2;
    }
    stderr.write('\n  توقف الفحص: ' + (error instanceof Error ? error.message : 'خطأ غير معروف') + '\n\n');
    return 3;
  }

  if (stderr.isTTY) stderr.write('\r\x1b[2K');

  const htmlPath = parsed.options.html === '-' ? null : resolve(parsed.options.html || defaultReportName(parsed.target));
  if (htmlPath) {
    await writeFile(htmlPath, renderHtmlReport(result), 'utf8');
  }

  if (parsed.options.json) {
    const json = JSON.stringify(renderJsonReport(result), null, 2);
    if (parsed.options.json === '-') stdout.write(json + '\n');
    else await writeFile(resolve(parsed.options.json), json + '\n', 'utf8');
  }

  if (parsed.options.sarif) {
    await writeFile(resolve(parsed.options.sarif), JSON.stringify(renderSarif(result), null, 2) + '\n', 'utf8');
  }
  if (parsed.options.csv) {
    await writeFile(resolve(parsed.options.csv), renderCsv(result), 'utf8');
  }

  if (parsed.options.json !== '-') {
    stdout.write(renderTerminalSummary(result, { color }));
    if (htmlPath) stdout.write('  التقرير الكامل: ' + htmlPath + '\n\n');
    if (parsed.options.json) stdout.write('  ملف JSON: ' + resolve(parsed.options.json) + '\n');
    if (parsed.options.sarif) stdout.write('  ملف SARIF: ' + resolve(parsed.options.sarif) + '\n');
    if (parsed.options.csv) stdout.write('  ملف CSV: ' + resolve(parsed.options.csv) + '\n');
    stdout.write('\n');
  }

  if (parsed.options.failOn) {
    const threshold = severityRank(parsed.options.failOn);
    const failed = result.findings.some((finding) => severityRank(finding.severity) <= threshold);
    return failed ? 1 : 0;
  }

  return 0;
}
