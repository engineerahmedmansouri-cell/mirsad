// JSON output, for automation and for feeding the report into other tools.
// The shape is stable and documented in the README.

/**
 * @param {any} result
 * @returns {object}
 */
export function renderJsonReport(result) {
  return {
    tool: 'mirsad',
    version: result.meta.version,
    target: result.meta.target,
    host: result.meta.host,
    scannedAt: result.meta.startedAt,
    durationMs: result.meta.durationMs,
    requests: result.meta.requests,
    summary: result.summary,
    findings: result.findings.map((finding) => ({
      id: finding.id,
      title: finding.title,
      severity: finding.severity,
      category: finding.category,
      evidence: finding.evidence,
      explain: finding.explain,
      risk: finding.risk,
      fix: finding.fix,
      verify: finding.verify
    })),
    notes: result.notes,
    scope: {
      readOnly: true,
      checks: 'headers, tls, cookies, paths, secrets, cors, info, assets, email',
      notCovered: [
        'injection (SQL, command, template)',
        'authentication and authorisation logic',
        'business logic flaws',
        'brute force and credential testing',
        'anything that changes state on the target'
      ]
    }
  };
}
