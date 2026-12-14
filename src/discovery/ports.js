// Lightweight TCP port check.
//
// This is not a port scanner in the nmap sense: no banner grabbing, no service
// fingerprinting, no OS detection, no half-open tricks. It opens a TCP
// connection to a short, published list of ports, notes whether the connection
// was accepted, and closes it. That is enough to answer the one question a site
// owner actually has: is my database port open to the internet?
//
// For anything deeper, use nmap. The README says so too.

import { connect } from 'node:net';

/**
 * @typedef {Object} PortDefinition
 * @property {number} port
 * @property {string} service
 * @property {'high'|'medium'|'low'|'info'} severity
 * @property {string} note
 */

/** @type {PortDefinition[]} */
export const COMMON_PORTS = [
  { port: 21, service: 'FTP', severity: 'high', note: 'نقل ملفات بدون تشفير، وغالباً بكلمة مرور واحدة' },
  { port: 22, service: 'SSH', severity: 'low', note: 'إدارة السيرفر عن بعد. طبيعي يكون مفتوح، لكن راجع كلمات المرور والمفاتيح' },
  { port: 23, service: 'Telnet', severity: 'high', note: 'اتصال بدون تشفير خالص. لو مفتوح، اقفله' },
  { port: 25, service: 'SMTP', severity: 'low', note: 'بريد صادر. لو مفتوح بلا مصادقة، ممكن يُستخدم في إرسال سبام باسمك' },
  { port: 53, service: 'DNS', severity: 'low', note: 'خدمة أسماء. مفتوح على الويب عادةً مش مقصود' },
  { port: 80, service: 'HTTP', severity: 'info', note: 'الويب العادي. المفروض يحوّل لـ 443' },
  { port: 110, service: 'POP3', severity: 'medium', note: 'سحب بريد قديم، غالباً بدون تشفير' },
  { port: 143, service: 'IMAP', severity: 'medium', note: 'بريد، لازم يكون مشفر ولو مفتوح' },
  { port: 443, service: 'HTTPS', severity: 'info', note: 'الويب المشفر. طبيعي' },
  { port: 445, service: 'SMB', severity: 'high', note: 'مشاركة ملفات ويندوز. عمرها ما تتفتح على الإنترنت' },
  { port: 1433, service: 'SQL Server', severity: 'high', note: 'قاعدة بيانات مايكروسوفت مكشوفة على الإنترنت' },
  { port: 3000, service: 'Node/React dev', severity: 'medium', note: 'سيرفر تطوير. غالباً بلا أي حماية' },
  { port: 3306, service: 'MySQL', severity: 'high', note: 'قاعدة بيانات مكشوفة. أخطر حاجة ممكن تظهر في الفحص' },
  { port: 3389, service: 'RDP', severity: 'high', note: 'سطح مكتب ويندوز عن بعد. هدف مفضل لهجمات الفدية' },
  { port: 5432, service: 'PostgreSQL', severity: 'high', note: 'قاعدة بيانات مكشوفة' },
  { port: 6379, service: 'Redis', severity: 'high', note: 'Redis بدون مصادقة افتراضياً. مكشوف = بيانات مكشوفة' },
  { port: 8000, service: 'HTTP alt', severity: 'medium', note: 'سيرفر تطوير أو API داخلي' },
  { port: 8080, service: 'HTTP proxy/alt', severity: 'medium', note: 'سيرفر بديل، غالباً لوحة إدارة بلا تشفير' },
  { port: 8443, service: 'HTTPS alt', severity: 'medium', note: 'لوحة إدارة أو خدمة داخلية' },
  { port: 9200, service: 'Elasticsearch', severity: 'high', note: 'محرك بحث بدون مصادقة افتراضياً، وبيرجّع كل البيانات' },
  { port: 27017, service: 'MongoDB', severity: 'high', note: 'قاعدة بيانات مكشوفة' }
];

/**
 * Open one TCP connection and close it.
 * @param {string} host
 * @param {number} port
 * @param {number} timeoutMs
 * @returns {Promise<{open: boolean, elapsedMs: number, error: string|null}>}
 */
function probePort(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    /** @type {import('node:net').Socket} */
    const socket = connect({ host, port });
    let settled = false;
    const done = (open, error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ open, elapsedMs: Date.now() - started, error });
    };
    socket.setTimeout(timeoutMs, () => done(false, 'timeout'));
    socket.once('connect', () => done(true, null));
    socket.once('error', (error) => done(false, /** @type {any} */ (error)?.code || 'error'));
  });
}

/**
 * @param {string} host
 * @param {{timeoutMs?: number, ports?: PortDefinition[], concurrency?: number}} [options]
 * @returns {Promise<{host: string, results: (PortDefinition & {open: boolean, elapsedMs: number})[], openPorts: number}>}
 */
export async function probePorts(host, options = {}) {
  const { timeoutMs = 3000, ports = COMMON_PORTS, concurrency = 8 } = options;
  const results = [];
  let cursor = 0;

  const workers = new Array(Math.min(concurrency, ports.length)).fill(0).map(async () => {
    for (;;) {
      const index = cursor;
      cursor += 1;
      if (index >= ports.length) return;
      const definition = ports[index];
      const outcome = await probePort(host, definition.port, timeoutMs);
      results.push({ ...definition, open: outcome.open, elapsedMs: outcome.elapsedMs });
    }
  });
  await Promise.all(workers);

  results.sort((a, b) => a.port - b.port);
  return { host, results, openPorts: results.filter((result) => result.open).length };
}
