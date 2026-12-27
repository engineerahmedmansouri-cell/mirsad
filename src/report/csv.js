// CSV output, for a spreadsheet a client can sort and tick off.

import { severityRank } from '../core/severity.js';

const COLUMNS = ['id', 'severity', 'category', 'title', 'evidence', 'risk', 'verify', 'fix_nginx', 'fix_app'];

/**
 * @param {string} value
 * @returns {string}
 */
function cell(value) {
  const text = String(value ?? '').replace(/\r?\n/g, ' ');
  // Evidence comes from the page being scanned, and a spreadsheet runs a cell
  // that starts with = + - @ as a formula. Prefixing a quote keeps it text.
  const guarded = /^[=+\-@\t\r]/.test(text) ? "'" + text : text;
  if (/[",]/.test(guarded)) return '"' + guarded.replace(/"/g, '""') + '"';
  return guarded;
}

/**
 * @param {any} result
 * @returns {string}
 */
export function renderCsv(result) {
  const lines = [COLUMNS.join(',')];
  const rows = [...result.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
  for (const finding of rows) {
    lines.push(
      [
        finding.id,
        finding.severity,
        finding.category,
        finding.title,
        finding.evidence,
        finding.risk,
        finding.verify,
        finding.fix?.nginx || '',
        finding.fix?.app || ''
      ]
        .map(cell)
        .join(',')
    );
  }
  return lines.join('\n') + '\n';
}
