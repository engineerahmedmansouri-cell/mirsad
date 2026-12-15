// The browser demo.
//
// It runs the checks a browser can actually run: DNS questions over DoH (which
// is CORS-enabled) and an HTTPS reachability probe. It cannot read response
// headers from another origin, so the header, cookie, path, secret, port and
// crawl checks live in the CLI. Saying that plainly is better than faking a
// full scan.

import { normalizeTarget, TargetError } from '../src/core/net-address.js';
import { collectEmailRecords } from '../src/core/dns.js';
import { analyzeEmail } from '../src/analyze/email.js';
import { materializeAll } from '../src/core/findings.js';
import { catalog } from '../src/content/index.js';
import { sortFindings, countBySeverity, SEVERITY_AR } from '../src/core/severity.js';
import { escapeHtml, truncate } from '../src/core/text.js';

const form = /** @type {HTMLFormElement} */ (document.getElementById('scan-form'));
const input = /** @type {HTMLInputElement} */ (document.getElementById('target'));
const runButton = /** @type {HTMLButtonElement} */ (document.getElementById('run'));
const statusEl = /** @type {HTMLElement} */ (document.getElementById('status'));
const resultsEl = /** @type {HTMLElement} */ (document.getElementById('results'));

const FIX_LABELS = {
  nginx: 'nginx',
  apache: 'Apache',
  vercel: 'Vercel',
  netlify: 'Netlify',
  cloudflare: 'Cloudflare',
  app: 'الكود / التطبيق'
};

/**
 * @param {string} message
 */
function setStatus(message) {
  statusEl.textContent = message;
}

/**
 * Probe HTTPS availability without reading anything from the response.
 * @param {string} origin
 * @returns {Promise<{https: boolean, http: boolean}>}
 */
async function probeTransport(origin) {
  const attempt = async (url) => {
    try {
      await fetch(url, { mode: 'no-cors', cache: 'no-store', signal: AbortSignal.timeout(8000) });
      return true;
    } catch {
      return false;
    }
  };
  const httpsOrigin = origin.replace(/^http:/, 'https:');
  const https = await attempt(httpsOrigin + '/');
  let http = false;
  if (location.protocol === 'https:') {
    // A browser blocks http:// subresources from an https page, so this probe is
    // inconclusive here and the page says so instead of guessing.
    http = false;
  } else {
    http = await attempt(origin.replace(/^https:/, 'http:') + '/');
  }
  return { https, http };
}

/**
 * @param {any[]} findings
 * @returns {string}
 */
function renderFindings(findings) {
  if (!findings.length) {
    return '<div class="card"><h3>مفيش نتائج في الفحوص دي</h3><p>سجلات البريد والوصول على HTTPS شكلهم سليم في اللي المتصفح يقدر يشوفه. ده مش ضمان للموقع كله.</p></div>';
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
        (finding.evidence ? '<p class="evidence">' + escapeHtml(truncate(finding.evidence, 300)) + '</p>' : '') +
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

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  resultsEl.innerHTML = '';
  runButton.disabled = true;

  let target;
  try {
    target = normalizeTarget(input.value);
  } catch (error) {
    setStatus(error instanceof TargetError ? error.message : 'العنوان غير صالح.');
    runButton.disabled = false;
    return;
  }

  const domain = target.hostname.replace(/^www\./, '');
  setStatus('بنسأل DNS عن ' + domain + '…');

  try {
    const records = await collectEmailRecords(domain);
    setStatus('بنتأكد من الوصول على HTTPS…');
    const transport = await probeTransport(target.origin);

    /** @type {any[]} */
    const raw = [...analyzeEmail(records)];

    if (!transport.https) {
      raw.push({
        id: 'tls.https.unavailable',
        evidence: 'المتصفح مقدرش يفتح ' + target.origin + ' على HTTPS',
        params: {}
      });
    }

    const findings = sortFindings(materializeAll(raw, catalog));
    const counts = countBySeverity(findings);

    const summary =
      'خلصنا: ' +
      findings.length +
      ' نتيجة (' +
      ['critical', 'high', 'medium', 'low', 'info']
        .filter((severity) => counts[severity])
        .map((severity) => SEVERITY_AR[severity] + ' ' + counts[severity])
        .join('، ') +
      ').';

    setStatus(summary);
    resultsEl.innerHTML = renderFindings(findings);
  } catch (error) {
    setStatus('الفحص توقف: ' + (error instanceof Error ? error.message : 'خطأ غير معروف'));
  } finally {
    runButton.disabled = false;
  }
});
