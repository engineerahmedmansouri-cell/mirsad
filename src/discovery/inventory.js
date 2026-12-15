// Inventory of hosts related to the target domain.
//
// This is deliberately not a findings list. A subdomain that exists and answers
// is not a vulnerability; a subdomain running an old PHP with a default admin
// panel is. The inventory shows what was observed on each host, and the operator
// decides what to look at. Hosts are only contacted when the operator asked for
// it with --related-scan.

import { safeFetch } from '../core/http.js';
import { resolveHost, pageTitle } from './hosts.js';
import { finding } from '../core/findings.js';
import { cleanText } from '../core/text.js';

/**
 * @typedef {Object} HostObservation
 * @property {string} host
 * @property {string[]} sources
 * @property {string[]} addresses
 * @property {string} status        "لم يتم الاتصال" | "https 200" | "خطأ" ...
 * @property {string} title
 * @property {string} note
 * @property {import('../core/findings.js').RawFinding[]} [findings]
 */

/**
 * @param {{host: string, sources: string[]}[]} hosts
 * @param {{
 *   limiter: {run: <T>(task: () => Promise<T>) => Promise<T>},
 *   contact?: boolean,
 *   maxContact?: number,
 *   timeoutMs?: number,
 *   fetchImpl?: typeof fetch,
 *   scanHost?: (host: string) => Promise<import('../core/findings.js').RawFinding[]>,
 *   onProgress?: (message: string) => void
 * }} options
 * @returns {Promise<HostObservation[]>}
 */
export async function inventoryHosts(hosts, options) {
  const {
    limiter,
    contact = false,
    maxContact = 5,
    timeoutMs = 8000,
    fetchImpl,
    scanHost,
    onProgress = () => {}
  } = options;

  /** @type {HostObservation[]} */
  const observations = [];
  let contacted = 0;

  for (const entry of hosts) {
    /** @type {HostObservation} */
    const observation = {
      host: entry.host,
      sources: entry.sources,
      addresses: await resolveHost(entry.host),
      status: 'لم يتم الاتصال',
      title: '',
      note: ''
    };

    if (!observation.addresses.length) {
      observation.status = 'لا يحل إلى عنوان';
      observation.note = 'الاسم موجود في السجلات العامة لكن مفيش له عنوان IP حالياً. ممكن يكون اتشال أو نسخة قديمة.';
      observations.push(observation);
      continue;
    }

    if (contact && contacted < maxContact) {
      contacted += 1;
      onProgress('زيارة النطاق المرتبط: ' + entry.host);
      try {
        const response = await limiter.run(() =>
          safeFetch('https://' + entry.host + '/', { timeoutMs, maxBytes: 256 * 1024, fetchImpl })
        );
        observation.status = 'HTTPS ' + response.status;
        observation.title = pageTitle(response.body || '');
        if (response.blockedRedirect) {
          observation.note = 'بيحوّل إلى دومين تاني: ' + cleanText(response.blockedRedirect);
        }
        if (scanHost) {
          observation.findings = await scanHost(entry.host);
        }
      } catch (error) {
        observation.status = 'تعذر الاتصال';
        observation.note = 'مفيش رد على HTTPS. ممكن الخدمة متوقفة، أو على HTTP بس، أو محمية.';
      }
    } else if (contact) {
      observation.note = 'اتخطى لأن الحد الأقصى للاتصال (' + maxContact + ') اتوصله.';
    }

    observations.push(observation);
  }

  return observations;
}

/**
 * A raw finding that carries an observation on a related host, so it renders in
 * the inventory section with the same Arabic text as everything else.
 * @param {string} id
 * @param {string} host
 * @param {string} evidence
 * @returns {import('../core/findings.js').RawFinding}
 */
export function relatedFinding(id, host, evidence) {
  return finding(id, cleanText(host) + ' — ' + cleanText(evidence), { host: cleanText(host) });
}
