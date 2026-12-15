// SARIF 2.1.0 output, so the scan can sit in a CI pipeline next to the other
// tools a team already runs.

import { severityRank } from '../core/severity.js';

const LEVEL = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note'
};

/**
 * @param {any} result
 * @returns {object}
 */
export function renderSarif(result) {
  const rules = new Map();
  for (const finding of result.findings) {
    if (rules.has(finding.id)) continue;
    rules.set(finding.id, {
      id: finding.id,
      name: finding.id,
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.explain },
      help: {
        text: [
          finding.explain,
          finding.risk ? 'الخطر: ' + finding.risk : '',
          Object.entries(finding.fix || {})
            .map(([stack, code]) => '[' + stack + ']\n' + code)
            .join('\n\n'),
          finding.verify ? 'التحقق: ' + finding.verify : ''
        ]
          .filter(Boolean)
          .join('\n\n')
      },
      defaultConfiguration: { level: LEVEL[finding.severity] || 'note' },
      properties: {
        severity: finding.severity,
        category: finding.category,
        references: finding.references || []
      }
    });
  }

  const ordered = [...rules.values()].sort((a, b) => a.id.localeCompare(b.id));
  const index = new Map(ordered.map((rule, position) => [rule.id, position]));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mirsad',
            version: result.meta.version,
            informationUri: 'https://github.com/engineerahmedmansouri-cell/mirsad',
            rules: ordered
          }
        },
        originalUriBaseIds: {
          '%SRCROOT%': { uri: result.meta.target }
        },
        results: [...result.findings]
          .sort((a, b) => severityRank(a.severity) - severityRank(b.severity))
          .map((finding) => ({
            ruleId: finding.id,
            ruleIndex: index.get(finding.id) ?? 0,
            level: LEVEL[finding.severity] || 'note',
            message: { text: finding.title + (finding.evidence ? ' — ' + finding.evidence : '') },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: result.meta.target }
                }
              }
            ],
            properties: { severity: finding.severity, category: finding.category }
          })),
        properties: {
          score: result.summary.score,
          grade: result.summary.grade,
          target: result.meta.target,
          scannedAt: result.meta.startedAt
        }
      }
    ]
  };
}
