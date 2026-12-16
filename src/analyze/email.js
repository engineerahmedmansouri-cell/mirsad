// Email and domain posture analysis: SPF, DMARC, DKIM, DNSSEC.

import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';

/**
 * @typedef {Object} EmailRecords
 * @property {string} domain
 * @property {{ok: boolean, records: string[], error: string|null}} spf
 * @property {{ok: boolean, records: string[], error: string|null}} dmarc
 * @property {{checked: string[], found: string[]}} dkim
 * @property {{signed: boolean, error: string|null}} dnssec
 * @property {{suffix: string, name: string}|null} [platform] set when the
 *   hostname belongs to a hosting platform that owns the DNS zone
 */

/**
 * @param {EmailRecords} records
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeEmail(records) {
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];
  if (!records) return findings;

  // ---- SPF ---------------------------------------------------------------
  const spfRecords = records.spf?.records || [];
  const parent = records.parent || null;
  const parentHasSpf = Boolean(parent && parent.spf && parent.spf.records && parent.spf.records.length);
  const parentHasDmarc = Boolean(parent && parent.dmarc && parent.dmarc.records && parent.dmarc.records.length);

  if (records.spf?.ok) {
    if (spfRecords.length === 0) {
      if (parentHasSpf) {
        findings.push(finding('email.spf.parent-policy', parent.domain, { parent: parent.domain }));
      } else if (records.platform) {
        findings.push(
          finding('email.spf.platform-managed', records.platform.suffix, { platform: records.platform.suffix })
        );
      } else {
        findings.push(finding('email.spf.missing', 'لا يوجد سجل TXT يبدأ بـ v=spf1 للنطاق ' + records.domain));
      }
    } else if (spfRecords.length > 1) {
      findings.push(
        finding('email.spf.multiple', spfRecords.length + ' سجلات SPF: ' + spfRecords.map((r) => cleanText(r).slice(0, 60)).join(' | '), {
          count: spfRecords.length
        })
      );
    } else {
      const record = spfRecords[0];
      const evidence = cleanText(record).slice(0, 200);
      if (/\s\+all\b/i.test(record)) {
        findings.push(finding('email.spf.permissive', evidence, { mechanism: '+all' }));
      } else if (/\s\?all\b/i.test(record)) {
        findings.push(finding('email.spf.permissive', evidence, { mechanism: '?all' }));
      } else if (!/\s[-~]all\b/i.test(record)) {
        findings.push(finding('email.spf.no-all', evidence, { mechanism: 'بدون all' }));
      }
      const lookups = (record.match(/\b(include:|a|mx|ptr|exists:|redirect=)/gi) || []).length;
      if (lookups > 10) {
        findings.push(finding('email.spf.too-many-lookups', evidence, { count: lookups }));
      }
    }
  }

  // ---- DMARC -------------------------------------------------------------
  const dmarcRecords = records.dmarc?.records || [];
  if (records.dmarc?.ok) {
    if (dmarcRecords.length === 0) {
      if (parentHasDmarc) {
        findings.push(finding('email.dmarc.parent-policy', parent.domain, { parent: parent.domain }));
      } else if (records.platform) {
        findings.push(
          finding('email.dmarc.platform-managed', records.platform.suffix, { platform: records.platform.suffix })
        );
      } else {
        findings.push(finding('email.dmarc.missing', 'لا يوجد سجل DMARC على _dmarc.' + records.domain));
      }
    } else {
      const record = dmarcRecords[0];
      const evidence = cleanText(record).slice(0, 200);
      const policy = /;\s*p\s*=\s*(none|quarantine|reject)/i.exec(record);
      const value = policy ? policy[1].toLowerCase() : 'none';
      if (value === 'none') {
        findings.push(finding('email.dmarc.policy-none', evidence, { policy: value }));
      }
      if (!/rua\s*=/i.test(record)) {
        findings.push(finding('email.dmarc.no-reporting', evidence));
      }
      if (/p\s*=\s*(quarantine|reject)/i.test(record) && !/sp\s*=/i.test(record)) {
        findings.push(finding('email.dmarc.no-subdomain-policy', evidence));
      }
    }
  }

  // ---- DNSSEC ------------------------------------------------------------
  if (records.dnssec && !records.dnssec.signed) {
    findings.push(finding('email.dnssec.missing', 'رد DNS للنطاق ' + records.domain + ' غير موقّع (AD flag غير موجود).'));
  }

  return findings;
}
