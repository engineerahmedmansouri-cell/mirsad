// CSV output, for a spreadsheet a client can sort and tick off.

import { severityRank } from '../core/severity.js';

const COLUMNS = ['id', 'severity', 'category', 'title', 'evidence', 'risk', 'verify', 'fix_nginx', 'fix_app'];

/**
 * @param {string} value
 * @returns {string}
 */
function cell(value) {
  const text = String(value ?? '').replace(/\r?\n/g, ' ');
  if (/[",]/.test(text)) return '"' + text.replace(/"/g, '""') + '"';
  return text;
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
