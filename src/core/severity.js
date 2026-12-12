// Severity scale, ordering and the score shown at the top of the report.

/** @typedef {'critical'|'high'|'medium'|'low'|'info'} Severity */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_AR = {
  critical: 'حرج',
  high: 'عالي',
  medium: 'متوسط',
  low: 'منخفض',
  info: 'معلومة'
};

export const SEVERITY_EN = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info'
};

const RANK = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4
};

/**
 * @param {unknown} value
 * @returns {Severity}
 */
export function normalizeSeverity(value) {
  const text = String(value || '').toLowerCase();
  return SEVERITIES.includes(/** @type {Severity} */ (text))
    ? /** @type {Severity} */ (text)
    : 'info';
}

/**
 * @param {Severity} severity
 * @returns {number}
 */
export function severityRank(severity) {
  return RANK[normalizeSeverity(severity)];
}

/**
 * Sort worst first, then by check id so the order is stable between runs.
 * @template {{severity: Severity, id: string, title?: string}} T
 * @param {T[]} findings
 * @returns {T[]}
 */
export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const bySeverity = severityRank(a.severity) - severityRank(b.severity);
    if (bySeverity !== 0) return bySeverity;
    return String(a.id).localeCompare(String(b.id));
  });
}

/**
 * @param {{severity: Severity}[]} findings
 * @returns {Record<Severity, number>}
 */
export function countBySeverity(findings) {
  /** @type {Record<Severity, number>} */
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) counts[normalizeSeverity(finding.severity)] += 1;
  return counts;
}

const WEIGHT = { critical: 25, high: 10, medium: 4, low: 1, info: 0 };

/**
 * A single 0-100 number for the report header. It is only a summary: the
 * findings themselves are the result, and the score never replaces them.
 * @param {{severity: Severity}[]} findings
 * @returns {{score: number, grade: string}}
 */
export function scoreFindings(findings) {
  const counts = countBySeverity(findings);
  let deduction = 0;
  for (const severity of SEVERITIES) {
    const weight = WEIGHT[severity];
    // Repeated findings of the same kind should not zero the score on their own,
    // so each severity level is damped after the first few hits.
    const hits = counts[severity];
    const damped = hits <= 3 ? hits : 3 + Math.sqrt(hits - 3);
    deduction += damped * weight;
  }
  const score = Math.max(0, Math.min(100, Math.round(100 - deduction)));
  let grade = 'A';
  if (score < 90) grade = 'B';
  if (score < 75) grade = 'C';
  if (score < 60) grade = 'D';
  if (score < 40) grade = 'E';
  if (score < 20) grade = 'F';
  return { score, grade };
}

/**
 * Worst severity in a list, or null when the list is empty.
 * @param {{severity: Severity}[]} findings
 * @returns {Severity|null}
 */
export function worstSeverity(findings) {
  if (!findings.length) return null;
  return sortFindings(
    findings.map((finding) => ({ ...finding, id: finding.id || '' }))
  )[0].severity;
}
