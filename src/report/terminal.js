// Terminal summary. Plain, scannable, and quiet when the run is clean.

import { SEVERITY_AR, SEVERITIES, countBySeverity } from '../core/severity.js';

const COLOR = {
  critical: '\x1b[41;97m',
  high: '\x1b[31m',
  medium: '\x1b[33m',
  low: '\x1b[34m',
  info: '\x1b[90m',
  reset: '\x1b[0m',
  dim: '\x1b[2m',
  bold: '\x1b[1m',
  green: '\x1b[32m'
};

/**
 * @param {NodeJS.WriteStream} stream
 * @returns {boolean}
 */
export function supportsColor(stream) {
  if (process.env.NO_COLOR) return false;
  return Boolean(stream && stream.isTTY);
}

/**
 * @param {any} result
 * @param {{color?: boolean, showFindings?: number}} [options]
 * @returns {string}
 */
export function renderTerminalSummary(result, options = {}) {
  const color = options.color !== false;
  const showFindings = options.showFindings ?? 12;
  const c = (code, text) => (color ? code + text + COLOR.reset : text);
  const counts = countBySeverity(result.findings);
  const lines = [];

  lines.push('');
  lines.push(c(COLOR.bold, 'مِرصاد — تقرير سريع') + c(COLOR.dim, '  |  ' + result.meta.target));
  lines.push(
    c(
      COLOR.dim,
      '  ' +
        Math.round(result.meta.durationMs / 1000) +
        ' ثانية، ' +
        result.meta.requests +
        ' طلب، التقدير ' +
        result.summary.grade +
        ' (' +
        result.summary.score +
        '/100)'
    )
  );
  lines.push('');

  const parts = SEVERITIES.filter((severity) => counts[severity] > 0).map((severity) =>
    c(COLOR[severity], ' ' + SEVERITY_AR[severity] + ' ' + counts[severity] + ' ')
  );
  lines.push('  ' + (parts.join('  ') || c(COLOR.green, ' مفيش نتائج ')));
  lines.push('');

  const ranked = result.findings.filter((finding) => finding.severity !== 'info').slice(0, showFindings);
  for (const finding of ranked) {
    const badge = c(COLOR[finding.severity], ' ' + SEVERITY_AR[finding.severity] + ' ');
    lines.push('  ' + badge + ' ' + finding.title);
    if (finding.evidence) lines.push('        ' + c(COLOR.dim, finding.evidence.slice(0, 120)));
  }

  if (result.findings.length > ranked.length) {
    lines.push(c(COLOR.dim, '  … و' + (result.findings.length - ranked.length) + ' نتيجة تانية في التقرير الكامل'));
  }

  if (result.notes?.length) {
    lines.push('');
    for (const note of result.notes) lines.push('  ' + c(COLOR.dim, '• ' + note));
  }

  lines.push('');
  return lines.join('\n');
}
