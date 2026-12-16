// One catalog of every finding Mirsad can report.
//
// If a check emits an id that is not here, the report shows the id and says the
// catalog is missing it. That is on purpose: a silent gap would let a finding
// reach a client with no explanation, which is the one thing this tool exists
// to avoid. test/catalog.test.js checks the two lists stay in step.

import { headersContent } from './headers.js';
import { transportContent } from './transport.js';
import { exposureContent } from './exposure.js';
import { secretsContent } from './secrets.js';
import { webContent } from './web.js';
import { emailContent } from './email.js';
import { discoveryContent } from './discovery.js';
import { activeContent } from './active.js';
import { wordpressContent } from './wordpress.js';

/** @type {Record<string, any>} */
export const catalog = Object.freeze({
  ...headersContent,
  ...transportContent,
  ...exposureContent,
  ...secretsContent,
  ...webContent,
  ...emailContent,
  ...discoveryContent,
  ...activeContent,
  ...wordpressContent
});

export const CATEGORIES = Object.freeze({
  headers: 'الترويسات الأمنية',
  tls: 'الاتصال والشهادة',
  cookies: 'الكوكيز',
  paths: 'ملفات ونقاط مكشوفة',
  secrets: 'مفاتيح مسرّبة',
  data: 'قاعدة البيانات',
  cors: 'مشاركة الموارد (CORS)',
  info: 'كشف معلومات',
  assets: 'موارد الصفحة',
  email: 'البريد والنطاق',
  ports: 'المنافذ',
  wordpress: 'WordPress',
  cve: 'ثغرات معروفة (CVE)',
  active: 'الفحص النشط',
  other: 'أخرى'
});

/**
 * @returns {string[]}
 */
export function catalogIds() {
  return Object.keys(catalog).sort();
}

/**
 * Every stack Mirsad writes a fix for, in the order the report shows them.
 */
export const FIX_STACKS = Object.freeze([
  ['nginx', 'nginx'],
  ['apache', 'Apache'],
  ['vercel', 'Vercel'],
  ['netlify', 'Netlify'],
  ['cloudflare', 'Cloudflare'],
  ['app', 'الكود / التطبيق']
]);
