// Information disclosure: versions, framework hints, verbose errors.

import { finding } from '../core/findings.js';
import { cleanText, oneLine } from '../core/text.js';

const VERSION_IN_SERVER = /\/\s*(\d+(?:\.\d+)+[a-z0-9.\-_]*)/i;

/**
 * @param {Record<string, string|string[]>} headers
 * @param {{resources?: {generator?: string|null}, notFoundBody?: string|null}} [context]
 * @returns {import('../core/findings.js').RawFinding[]}
 */
export function analyzeInfoDisclosure(headers, context = {}) {
  /** @type {import('../core/findings.js').RawFinding[]} */
  const findings = [];

  const read = (name) => {
    const value = headers[name];
    if (value === undefined) return '';
    return (Array.isArray(value) ? value.join(', ') : String(value)).trim();
  };

  const server = read('server');
  if (server && VERSION_IN_SERVER.test(server)) {
    findings.push(finding('info.server-version', cleanText(server).slice(0, 120), { value: cleanText(server).slice(0, 60) }));
  }

  const poweredBy = read('x-powered-by');
  if (poweredBy) {
    findings.push(finding('info.powered-by', cleanText(poweredBy).slice(0, 120), { value: cleanText(poweredBy).slice(0, 60) }));
  }

  const aspNet = read('x-aspnet-version') || read('x-aspnetmvc-version');
  if (aspNet) {
    findings.push(finding('info.framework-version', cleanText(aspNet).slice(0, 120), { value: cleanText(aspNet).slice(0, 60) }));
  }

  if (context.resources?.generator) {
    findings.push(
      finding('info.meta-generator', context.resources.generator, { value: context.resources.generator })
    );
  }

  const errorSignatures = [
    /Traceback \(most recent call last\)/i,
    /Fatal error:\s*Uncaught/i,
    /Warning:\s*mysqli?_/i,
    /SQL syntax.*MySQL/i,
    /System\.Data\.SqlClient/i,
    /at [\w$.]+\([\w$.<>,\s]*\)\s+in .*:\s*line \d+/i,
    /Whitelabel Error Page/i,
    /<b>Notice<\/b>:\s+Undefined/i,
    /ORA-\d{5}/i,
    /stack trace/i
  ];

  const notFound = String(context.notFoundBody || '');
  if (notFound) {
    for (const signature of errorSignatures) {
      const match = signature.exec(notFound);
      if (match) {
        findings.push(
          finding('info.verbose-error', oneLine(notFound.slice(Math.max(0, match.index - 40), match.index + 120)), {
            sample: oneLine(match[0]).slice(0, 80)
          })
        );
        break;
      }
    }
  }

  return findings;
}
