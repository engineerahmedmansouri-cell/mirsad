// The browser demo.
//
// Two things live here, and they are deliberately separate:
//
//   1. A complete report, rendered from a fixture site that ships with the repo.
//      No network, no scanning, no input. It is what a first-time visitor sees.
//   2. An opt-in self-scan that runs in the visitor's own browser: public DNS
//      questions over DoH and one HTTPS request. The visitor's request, the
//      visitor's address, governed by their browser and by CORS.
//
// There is no server-side fetching here, no storage, no logging and no
// transmission of the target or the results anywhere. The active module does not
// exist in this page at all.

import { demoReport } from './demo-report.js';
import { normalizeTarget, TargetError } from '../src/core/net-address.js';
import { collectEmailRecords } from '../src/core/dns.js';
import { analyzeEmail } from '../src/analyze/email.js';
import { materializeAll } from '../src/core/findings.js';
import { catalog } from '../src/content/index.js';
import { sortFindings, countBySeverity, SEVERITY_AR, SEVERITIES } from '../src/core/severity.js';
import { escapeHtml, truncate } from '../src/core/text.js';

const own = /** @type {HTMLInputElement} */ (document.getElementById('own'));
const form = /** @type {HTMLFormElement} */ (document.getElementById('scan-form'));
const input = /** @type {HTMLInputElement} */ (document.getElementById('target'));
const runButton = /** @type {HTMLButtonElement} */ (document.getElementById('run'));
const statusEl = /** @type {HTMLElement} */ (document.getElementById('status'));
const resultsEl = /** @type {HTMLElement} */ (document.getElementById('results'));
const demoSummaryEl = /** @type {HTMLElement} */ (document.getElementById('demo-summary'));
const demoResultsEl = /** @type {HTMLElement} */ (document.getElementById('demo-results'));

const FIX_LABELS = {
  nginx: 'nginx',
  apache: 'Apache',
  vercel: 'Vercel',
  netlify: 'Netlify',
  cloudflare: 'Cloudflare',
  app: 'الكود / التطبيق'
};

/**
 * @param {any} summary
 * @returns {string}
 */
function renderSummary(summary) {
  const counts = summary.counts;
  const chips = SEVERITIES.filter((severity) => counts[severity] > 0)
    .map(
      (severity) =>
        '<span class="chip ' +
        severity +
        '">' +
        escapeHtml(SEVERITY_AR[severity]) +
        ' <b>' +
        counts[severity] +
        '</b></span>'
    )
    .join('');
  return (
    '<div class="score"><b>' +
    escapeHtml(summary.score) +
    '</b> من 100 — ' +
    escapeHtml(summary.grade) +
    '</div>' +
    chips
  );
}

/**
 * @param {any[]} findings
 * @returns {string}
 */
function renderFindings(findings) {
  if (!findings.length) {
    return '<div class="card"><h3>مفيش نتائج في الفحوص دي</h3><p>ده مش ضمان للموقع كله — راجع نطاق الفحص.</p></div>';
  }
  return findings
    .map((finding) => {
      const fixes = Object.entries(finding.fix || {})
        .map(
          ([stack, code]) =>
            '<div class="label">' + escapeHtml(FIX_LABELS[stack] || stack) + '</div><pre>' + escapeHtml(code) + '</pre>'
        )
        .join('');
      return (
        '<div class="card"><h3><span class="sev ' +
        escapeHtml(finding.severity) +
        '">' +
        escapeHtml(SEVERITY_AR[finding.severity] || finding.severity) +
        '</span>' +
        escapeHtml(finding.title) +
        '</h3>' +
        (finding.evidence ? '<p class="evidence" dir="auto">' + escapeHtml(truncate(finding.evidence, 300)) + '</p>' : '') +
        '<p>' +
        escapeHtml(finding.explain) +
        '</p>' +
        (finding.risk ? '<p><b>الخطر:</b> ' + escapeHtml(finding.risk) + '</p>' : '') +
        fixes +
        (finding.verify ? '<div class="label">إزاي تتأكد:</div><p>' + escapeHtml(finding.verify) + '</p>' : '') +
        '</div>'
      );
    })
    .join('');
}

// ---- 1. the bundled report ------------------------------------------------

demoSummaryEl.innerHTML = renderSummary(demoReport.summary);
demoResultsEl.innerHTML = renderFindings(demoReport.findings);

// A single-file build has no sibling demo-report.html to link to.
const demoLink = document.getElementById('demo-link');
if (demoLink && location.protocol === 'file:') demoLink.setAttribute('hidden', 'hidden');

// ---- 2. the opt-in self-scan ---------------------------------------------

own.addEventListener('change', () => {
  const allowed = own.checked;
  input.disabled = !allowed;
  runButton.disabled = !allowed;
  if (allowed) {
    input.focus();
    statusEl.textContent = '';
  } else {
    statusEl.textContent = 'الفحص الحقيقي مقفول لحد ما تأكد إنك مالك الموقع أو عندك إذن.';
    resultsEl.innerHTML = '';
  }
});

/**
 * One HTTPS request, from the visitor's browser, without reading anything back.
 * @param {string} origin
 * @returns {Promise<boolean>}
 */
async function probeHttps(origin) {
  try {
    await fetch(origin.replace(/^http:/, 'https:') + '/', {
      mode: 'no-cors',
      cache: 'no-store',
      signal: AbortSignal.timeout(8000)
    });
    return true;
  } catch {
    return false;
  }
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!own.checked) return;
  resultsEl.innerHTML = '';
  runButton.disabled = true;

  let target;
  try {
    target = normalizeTarget(input.value);
  } catch (error) {
    statusEl.textContent = error instanceof TargetError ? error.message : 'العنوان غير صالح.';
    runButton.disabled = false;
    return;
  }

  const domain = target.hostname.replace(/^www\./, '');
  statusEl.textContent = 'بنسأل DNS عن ' + domain + '…';

  try {
    const records = await collectEmailRecords(domain);
    statusEl.textContent = 'بنتأكد من الوصول على HTTPS…';
    const httpsWorks = await probeHttps(target.origin);

    /** @type {any[]} */
    const raw = [...analyzeEmail(records)];
    if (!httpsWorks) {
      raw.push({
        id: 'tls.https.unavailable',
        evidence: 'المتصفح مقدرش يفتح ' + target.origin + ' على HTTPS',
        params: {}
      });
    }

    const findings = sortFindings(materializeAll(raw, catalog));
    const counts = countBySeverity(findings);
    statusEl.textContent =
      'خلصنا: ' +
      findings.length +
      ' نتيجة (' +
      SEVERITIES.filter((severity) => counts[severity])
        .map((severity) => SEVERITY_AR[severity] + ' ' + counts[severity])
        .join('، ') +
      ').';
    resultsEl.innerHTML = renderFindings(findings);
  } catch (error) {
    statusEl.textContent = 'الفحص توقف: ' + (error instanceof Error ? error.message : 'خطأ غير معروف');
  } finally {
    runButton.disabled = false;
  }
});
