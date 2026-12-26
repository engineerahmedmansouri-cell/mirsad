// The HTML report: one file, right-to-left Arabic, no external assets, and no
// JavaScript at all. A report you can email to a client cannot be allowed to
// run code, so it does not contain any.

import { escapeHtml, oneLine, safeHref, truncate } from '../core/text.js';
import { SEVERITY_AR, SEVERITIES } from '../core/severity.js';
import { CATEGORIES, FIX_STACKS } from '../content/index.js';
import { VERSION } from '../version.js';

/**
 * @param {string} value
 * @returns {string}
 */
function safe(value) {
  return escapeHtml(oneLine(value));
}

/**
 * @param {string} value
 * @returns {string}
 */
function safeBlock(value) {
  return escapeHtml(String(value ?? ''));
}

const STYLES = `
:root {
  --ink: #16181d;
  --muted: #5b6472;
  --line: #e3e6ec;
  --bg: #ffffff;
  --panel: #f6f7f9;
  --critical: #a4231c;
  --high: #c33a1e;
  --medium: #b07a12;
  --low: #2f6fb5;
  --info: #5b6472;
  --accent: #0f3d2e;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: "Segoe UI", "Noto Naskh Arabic", "Amiri", Tahoma, Arial, sans-serif;
  font-size: 16px;
  line-height: 1.85;
}
.wrap { max-width: 980px; margin: 0 auto; padding: 32px 22px 64px; }
header.report-head { border-bottom: 3px solid var(--accent); padding-bottom: 18px; margin-bottom: 26px; }
.brand { display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; }
.brand h1 { font-size: 30px; margin: 0; letter-spacing: 0; }
.brand .latin { color: var(--muted); font-size: 15px; font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; }
.target { margin: 10px 0 0; font-size: 17px; }
.target .url { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; direction: ltr; unicode-bidi: embed; }
.meta { color: var(--muted); font-size: 14px; margin-top: 6px; }
.score-row { display: flex; gap: 18px; align-items: center; flex-wrap: wrap; margin-top: 18px; }
.score { display: flex; align-items: baseline; gap: 8px; border: 1px solid var(--line); border-radius: 10px; padding: 10px 16px; background: var(--panel); }
.score .num { font-size: 30px; font-weight: 700; }
.score .grade { font-size: 15px; color: var(--muted); }
.chips { display: flex; gap: 8px; flex-wrap: wrap; }
.chip { border-radius: 999px; padding: 3px 12px; font-size: 14px; border: 1px solid var(--line); background: #fff; }
.chip b { font-weight: 700; }
.chip.critical { border-color: var(--critical); color: var(--critical); }
.chip.high { border-color: var(--high); color: var(--high); }
.chip.medium { border-color: var(--medium); color: var(--medium); }
.chip.low { border-color: var(--low); color: var(--low); }
.chip.info { border-color: var(--info); color: var(--info); }
h2.section { font-size: 21px; margin: 34px 0 14px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }
.notes { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 14px 18px; font-size: 15px; }
.notes ul { margin: 8px 0 0; padding-inline-start: 22px; }
.notes li { margin-bottom: 6px; }
.finding { border: 1px solid var(--line); border-radius: 12px; margin-bottom: 22px; overflow: hidden; break-inside: avoid; }
.finding > .head { display: flex; gap: 12px; align-items: flex-start; padding: 16px 18px; background: var(--panel); border-bottom: 1px solid var(--line); }
.sev { flex: 0 0 auto; font-size: 13px; font-weight: 700; color: #fff; border-radius: 6px; padding: 2px 10px; margin-top: 6px; }
.sev.critical { background: var(--critical); }
.sev.high { background: var(--high); }
.sev.medium { background: var(--medium); }
.sev.low { background: var(--low); }
.sev.info { background: var(--info); }
.head h3 { margin: 0; font-size: 19px; }
.head .cat { color: var(--muted); font-size: 13px; margin-top: 2px; }
.body { padding: 6px 18px 18px; }
.block { margin-top: 16px; }
.block h4 { margin: 0 0 4px; font-size: 15px; color: var(--accent); }
.block p { margin: 0; }
.evidence { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 13px; direction: ltr; text-align: left; background: #f2f3f5; border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; margin: 10px 0 0; white-space: pre-wrap; word-break: break-word; }
.stack { margin-top: 12px; }
.stack .label { font-size: 13px; color: var(--muted); margin-bottom: 4px; font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; }
pre { margin: 0; background: #10161c; color: #e8edf3; border-radius: 8px; padding: 12px 14px; overflow-x: auto; font-size: 13px; line-height: 1.65; direction: ltr; text-align: left; white-space: pre-wrap; word-break: break-word; }
.verify { border-inline-start: 3px solid var(--accent); padding-inline-start: 12px; }
.refs { font-size: 13px; color: var(--muted); margin-top: 12px; }
.refs a { color: var(--muted); direction: ltr; display: inline-block; }
footer.report-foot { margin-top: 44px; padding-top: 18px; border-top: 1px solid var(--line); color: var(--muted); font-size: 13px; }
footer.report-foot p { margin: 6px 0; }
.method { font-size: 14px; }
table.map { width: 100%; border-collapse: collapse; font-size: 14px; margin: 12px 0 22px; }
table.map th, table.map td { border: 1px solid var(--line); padding: 7px 10px; text-align: right; vertical-align: top; }
table.map th { background: var(--panel); font-weight: 700; }
table.map td[dir="ltr"] { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 12.5px; text-align: left; }
.block ul { margin: 4px 0 0; padding-inline-start: 22px; }
.host-findings { margin-top: 8px; display: grid; gap: 4px; font-size: 13px; }
.host-findings .sev { margin-inline-end: 6px; }
@media print {
  body { font-size: 12pt; }
  .wrap { max-width: none; padding: 0; }
  .finding { break-inside: avoid; }
  pre { background: #f2f3f5; color: #10161c; border: 1px solid #ccc; }
}
`;

/**
 * @param {import('../core/severity.js').Severity} severity
 * @returns {string}
 */
function sevLabel(severity) {
  return SEVERITY_AR[severity] || severity;
}


/**
 * الثغرات المعروفة في المكونات، من قاعدة NVD الرسمية.
 * القسم ده منفصل عن النتائج لأن مصدره قاعدة بيانات خارجية مش فحص على الموقع.
 * @param {any} cveLive
 * @returns {string}
 */
function renderCveLive(cveLive) {
  if (!cveLive || !cveLive.items || !cveLive.items.length) return '';

  const meta = cveLive.meta || {};
  const sourceLine =
    meta.source === 'live'
      ? 'البيانات اتقرأت من قاعدة NVD الرسمية أثناء الفحص.'
      : meta.source === 'cache'
        ? 'البيانات من كاش محلي بتاريخ ' + (meta.cacheDate || 'غير معروف') + (meta.stale ? ' (آخر تحديث ناجح).' : '.')
        : 'قاعدة NVD مش متاحة، والقسم ده فاضي عن قصد بدل ما نخمّن.';

  const rows = [];
  for (const component of cveLive.items) {
    for (const cve of component.cves || []) {
      const link = (cve.references || [])[0];
      rows.push('<tr><td dir="ltr"><b>' + safe(cve.id) + '</b></td>' +
        '<td>' + (cve.score === null ? '—' : safe(String(cve.score))) + '<br><span class="sev ' + safe(cve.severity) + '">' + safe(sevLabel(cve.severity)) + '</span></td>' +
        '<td dir="auto">' + safe(component.label) + ' <span dir="ltr">' + safe(component.version) + '</span></td>' +
        '<td dir="ltr">' + (link ? '<a href="' + escapeHtml(safeHref(link)) + '" rel="noopener noreferrer">' + safe(link) + '</a>' : '—') + '</td>' +
        '<td dir="auto">حدّث ' + safe(component.label) + ' لآخر إصدار مدعوم، وبعدها أعد التشغيل واتأكد من الإصدار.</td></tr>');
    }
  }

  if (!rows.length) return '';

  return '<h2 class="section">ثغرات معروفة في المكونات (' + rows.length + ')</h2>' +
    '<div class="notes"><p>' + safe(sourceLine) + ' المصدر: NVD (NIST). المطابقة بالإصدار اللي الموقع بيعلنه، مش بالتخمين، فالمكوّن اللي بيخفي إصداره مش بيظهر هنا.</p></div>' +
    '<table class="cve-table"><thead><tr><th>CVE</th><th>CVSS</th><th>المكوّن</th><th>المصدر الرسمي</th><th>التصليح</th></tr></thead><tbody>' +
    rows.join('') + '</tbody></table>';
}

/**
 * @param {any} result
 * @param {{generatedAt?: Date}} [options]
 * @returns {string}
 */
export function renderHtmlReport(result, options = {}) {
  const generatedAt = options.generatedAt || new Date();
  const counts = result.summary.counts;
  const host = result.meta.host;

  const chips = SEVERITIES.filter((severity) => counts[severity] > 0)
    .map(
      (severity) =>
        '<span class="chip ' + severity + '">' + sevLabel(severity) + ' <b>' + counts[severity] + '</b></span>'
    )
    .join('');

  const findingsHtml = result.findings.length
    ? result.findings.map((finding) => renderFinding(finding)).join('\n')
    : '<p>لم يتم العثور على مشاكل في الفحوص التي تم تشغيلها. راجع قسم "نطاق الفحص" تحت قبل ما تعتبر ده ضماناً كاملاً.</p>';

  const notesHtml = result.notes?.length
    ? '<ul>' + result.notes.map((note) => '<li>' + safe(note) + '</li>').join('') + '</ul>'
    : '<p>لا ملاحظات.</p>';

  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>تقرير مِرصاد — ${safe(host)}</title>
<style>${STYLES}  .cve-table { width: 100%; border-collapse: collapse; margin: 8px 0 18px; font-size: 13px; }
  .cve-table th, .cve-table td { border: 1px solid #2a2f36; padding: 6px 8px; text-align: right; vertical-align: top; }
  .cve-table th { background: #1b2027; font-weight: 600; }
  .cve-table a { word-break: break-all; }
</style>
</head>
<body>
<div class="wrap">
<header class="report-head">
  <div class="brand">
    <h1>مِرصاد</h1>
    <span class="latin">Mirsad — web security report</span>
  </div>
  <p class="target">الموقع: <span class="url">${safe(result.meta.target)}</span></p>
  <div class="meta">
    تاريخ الفحص: ${safe(generatedAt.toLocaleString('ar-EG', { timeZone: 'Africa/Cairo' }))} —
    المدة: ${Math.round(result.meta.durationMs / 1000)} ثانية —
    عدد الطلبات: ${result.meta.requests}
  </div>
  <div class="score-row">
    <div class="score"><span class="num">${result.summary.score}</span><span class="grade">من 100 — التقدير ${safe(result.summary.grade)}</span></div>
    <div class="chips">${chips || '<span class="chip">مفيش نتائج</span>'}${
      result.summary.tlsGrade ? '<span class="chip">TLS ' + safe(result.summary.tlsGrade.grade) + '</span>' : ''
    }</div>
  </div>
</header>

<h2 class="section">ملاحظات الفحص</h2>
<div class="notes">${notesHtml}</div>

${renderCveLive(result.cveLive)}

<h2 class="section">النتائج (${result.findings.length})</h2>
${findingsHtml}

${renderDetected(result.detected)}
${renderRelated(result.related)}
${renderLogic(result.logic)}

<footer class="report-foot">
  <h2 class="section">نطاق الفحص وحدوده</h2>
  <p class="method">
    الفحص ده قراءة فقط: طلبات GET على صفحات عامة، وقراءة ترويسات، وسؤال DNS، واتصال TLS واحد. مفيش حقن،
    ولا تخريب، ولا محاولة دخول، ولا تجربة كلمات مرور، ولا أي طلب بيعدّل حاجة في الموقع.
  </p>
  <p class="method">
    يعني إيه "مفيش نتائج"؟ معناه إن الفحوص المحددة في القائمة دي ملقيتش مشكلة. مش معناه إن الموقع آمن.
    الثغرات المنطقية، وصلاحيات المستخدمين، وثغرات الكود نفسه (زي SQL injection أو IDOR) مش ضمن نطاق الأداة.
  </p>
  <p class="method">
    حدود معروفة: تحليل HTML بيتم بتعابير نمطية مش بمحلّل كامل، فصفحة مكسورة عمداً ممكن تخفي عنها مورد.
    وفحص المسارات محترم لـ robots.txt، فالمسارات اللي الموقع مانع الزحف عليها مش مفحوصة.
  </p>
  <p>تم إنشاء التقرير بواسطة مِرصاد ${VERSION} — أداة مفتوحة المصدر.</p>
</footer>
</div>
</body>
</html>
`;
}

/**
 * @param {any} finding
 * @returns {string}
 */
function renderFinding(finding) {
  const stacks = FIX_STACKS.filter(([key]) => finding.fix && finding.fix[key]);
  const fixHtml = stacks
    .map(
      ([key, label]) =>
        '<div class="stack"><div class="label">' +
        safe(label) +
        '</div><pre>' +
        safeBlock(finding.fix[key]) +
        '</pre></div>'
    )
    .join('\n');

  const refs = finding.references?.length
    ? '<div class="refs">مراجع: ' +
      finding.references.map((url) => '<a href="' + escapeHtml(safeHref(url)) + '" rel="noopener noreferrer">' + escapeHtml(url) + '</a>').join(' ') +
      '</div>'
    : '';

  return `<article class="finding">
  <div class="head">
    <span class="sev ${safe(finding.severity)}">${safe(sevLabel(finding.severity))}</span>
    <div>
      <h3>${safe(finding.title)}</h3>
      <div class="cat">${safe(CATEGORIES[finding.category] || finding.category)} — <span dir="ltr">${safe(finding.id)}</span></div>
    </div>
  </div>
  <div class="body">
    ${finding.evidence ? '<p class="evidence" dir="auto">' + safe(truncate(finding.evidence, 400)) + '</p>' : ''}
    <div class="block"><h4>يعني إيه</h4><p>${safe(finding.explain)}</p></div>
    ${finding.risk ? '<div class="block"><h4>الخطر</h4><p>' + safe(finding.risk) + '</p></div>' : ''}
    ${fixHtml ? '<div class="block"><h4>الحل</h4>' + fixHtml + '</div>' : ''}
    ${finding.verify ? '<div class="block"><h4>إزاي تتأكد إن الحل اشتغل</h4><p class="verify">' + safe(finding.verify) + '</p></div>' : ''}
    ${refs}
  </div>
</article>`;
}


/**
 * Technologies that were recognised, with the version when it could be read.
 * @param {any[]|undefined} detected
 * @returns {string}
 */
function renderDetected(detected) {
  if (!Array.isArray(detected) || !detected.length) return '';
  const rows = detected
    .map(
      (item) =>
        '<tr><td>' +
        safe(item.label) +
        '</td><td dir="ltr">' +
        safe(item.version || 'غير مقروء') +
        '</td><td dir="ltr">' +
        safe(item.evidence || '') +
        '</td></tr>'
    )
    .join('');
  return `<h2 class="section">التقنيات المكتشفة</h2>
<div class="notes"><table class="map"><thead><tr><th>التقنية</th><th>الإصدار</th><th>من فين اتقري</th></tr></thead><tbody>${rows}</tbody></table>
<p class="method">الإصدار بيتقري من ترويسة أو ملف أو مسار. لو مكتوب "غير مقروء"، يبقى الموقع بيخفي الإصدار، ومفيش مطابقة CVE اتعملت له.</p></div>`;
}

/**
 * The crawl map. Deliberately not part of the findings list: it is a set of
 * questions, not a result.
 * @param {any} logic
 * @returns {string}
 */
function renderLogic(logic) {
  if (!logic || !Array.isArray(logic.endpoints) || !logic.endpoints.length) return '';
  const endpoints = logic.endpoints
    .slice(0, 60)
    .map(
      (endpoint) =>
        '<tr><td dir="ltr">' +
        safe(endpoint.method) +
        '</td><td dir="ltr">' +
        safe(endpoint.path) +
        '</td><td>' +
        safe(endpoint.type === 'form' ? 'فورم' : 'رابط') +
        '</td><td dir="ltr">' +
        safe((endpoint.params || []).join(', ')) +
        '</td><td>' +
        (endpoint.stateChanging ? 'نعم' : 'لا') +
        '</td></tr>'
    )
    .join('');

  const risks = (logic.risks || [])
    .map(
      (risk) =>
        '<article class="finding"><div class="head"><span class="sev info">للمراجعة</span><div><h3>' +
        safe(risk.title) +
        '</h3><div class="cat" dir="ltr">' +
        safe(risk.endpoint) +
        '</div></div></div><div class="body"><div class="block"><h4>اللي اتشاف</h4><p>' +
        safe(risk.detail) +
        '</p></div><div class="block"><h4>أسئلة تتأكد منها بنفسك</h4><ul>' +
        (risk.questions || []).map((question) => '<li>' + safe(question) + '</li>').join('') +
        '</ul></div></div></article>'
    )
    .join('');

  return `<h2 class="section">خريطة الموقع وأسئلة للمراجعة اليدوية</h2>
<div class="notes">
  <p class="method">
    القسم ده <b>مش نتائج</b>. دي خريطة للنقاط اللي الموقع بيستقبل فيها بيانات، والأسئلة اللي محتاجة حد يجاوبها بنفسه.
    الأداة مش بتعرف تقرا كود السيرفر، فمش ممكن تحكم لو السعر بيتحقق على السيرفر ولا لأ. اللي تعمله إنها تشاور على المكان الصح.
  </p>
</div>
<p class="method">الصفحات: ${logic.stats?.pages ?? 0} — الفورمات: ${logic.stats?.forms ?? 0} — الروابط: ${logic.stats?.links ?? 0}</p>
<table class="map"><thead><tr><th>الطريقة</th><th>المسار</th><th>النوع</th><th>المعاملات</th><th>بيغيّر حاجة؟</th></tr></thead><tbody>${endpoints}</tbody></table>
${risks}`;
}


/**
 * Related hosts: an inventory, not findings.
 * @param {any} related
 * @returns {string}
 */
function renderRelated(related) {
  if (!related || !Array.isArray(related.hosts)) return '';

  const rows = related.hosts
    .map((host) => {
      const findings = Array.isArray(host.findings) ? host.findings : [];
      const chips = findings
        .map(
          (item) =>
            '<div><span class="sev ' +
            safe(item.severity) +
            '">' +
            safe(sevLabel(item.severity)) +
            '</span> ' +
            safe(item.title) +
            '</div>'
        )
        .join('');
      return (
        '<tr><td dir="ltr">' +
        safe(host.host) +
        '</td><td dir="ltr">' +
        safe((host.addresses || []).join(', ') || '—') +
        '</td><td>' +
        safe(host.status || '') +
        '</td><td>' +
        safe(host.title || '—') +
        '</td><td>' +
        safe(host.note || '') +
        (chips ? '<div class="host-findings">' + chips + '</div>' : '') +
        '</td></tr>'
      );
    })
    .join('');

  const sources = (related.sources || [])
    .map(
      (source) =>
        safe(source.name) +
        (source.ok ? ' — ' + source.count + ' اسم' : ' — مش متاح (' + safe(source.error || '') + ')')
    )
    .join('؛ ');

  return `<h2 class="section">نطاقات مرتبطة (جرد)</h2>
<div class="notes">
  <p class="method">
    الأسماء دي اتجمعت من مصادر سلبية بس: سجلات الشهادات العامة، وبيانات DNS عامة.
    مفيش تخمين أسماء، ومفيش محاولة نقل منطقة DNS (AXFR)، ومفيش أي اتصال بالأسماء دي
    ${related.scanned ? 'إلا اللي اتزار منها تحت الحد اللي انت حددته.' : 'خالص — الجرد ده مبني على السجلات العامة بس.'}
  </p>
  <p class="method">المصادر: ${sources || 'مفيش'}${related.truncated ? ' — القايمة اتقصت عند الحد.' : ''}</p>
  <p class="method">
    القسم ده <b>مش نتائج</b>: وجود نطاق مش مشكلة، وغيابه مش دليل على إنه مش موجود.
    النتائج اللي تحت كل نطاق (لو فيه) مش محسوبة في تقدير الموقع الأساسي، لأنها خدمات منفصلة.
  </p>
</div>
<table class="map"><thead><tr><th>النطاق</th><th>العناوين</th><th>الحالة</th><th>عنوان الصفحة</th><th>ملاحظات</th></tr></thead><tbody>${rows}</tbody></table>`;
}
