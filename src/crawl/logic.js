// Business-logic mapping.
//
// This module does not report vulnerabilities. It cannot: whether a price is
// trusted from the client, or whether a delete action checks the owner, is a
// question about server code that no HTTP response answers. What it does is
// point at the places where those questions matter and write the question down.
//
// Everything here is severity "info" and lands in its own report section, never
// in the findings list. That distinction is the honest part of the design.

import { cleanText, oneLine } from '../core/text.js';
import { stripQuery } from '../core/urls.js';

const MONEY_FIELD = /^(price|amount|total|subtotal|cost|fee|fees|discount|shipping|tax|vat|grand_?total|unit_?price|rate)$/i;
const ROLE_FIELD = /^(role|roles|is_?admin|admin|permission|permissions|level|plan|tier|status|type|owner|user_?id|account_?id)$/i;
const DESTRUCTIVE_PATH = /(delete|remove|destroy|drop|ban|unban|revoke|approve|reject|reset|purge|cancel|refund|deactivate)/i;
const ID_PARAM = /^(id|uid|user_?id|order_?id|invoice|item|pid|product_?id|account|ref|no|num)$/i;

/**
 * @typedef {Object} LogicRisk
 * @property {string} id
 * @property {string} title
 * @property {string} detail
 * @property {string} endpoint
 * @property {string[]} questions
 */

/**
 * @typedef {Object} Endpoint
 * @property {string} method
 * @property {string} path
 * @property {string} type
 * @property {string[]} params
 * @property {boolean} stateChanging
 */

/**
 * @param {import('./crawl.js').CrawledPage[]} pages
 * @returns {{endpoints: Endpoint[], risks: LogicRisk[], stats: {pages: number, forms: number, links: number}}}
 */
export function analyzeLogic(pages) {
  /** @type {Map<string, Endpoint>} */
  const endpoints = new Map();
  /** @type {LogicRisk[]} */
  const risks = [];
  const seenRisk = new Set();
  let formCount = 0;
  let linkCount = 0;

  const addEndpoint = (method, url, type, params) => {
    const path = stripQuery(url);
    const key = method + ' ' + path;
    const existing = endpoints.get(key);
    if (existing) {
      for (const param of params) if (!existing.params.includes(param)) existing.params.push(param);
      if (DESTRUCTIVE_PATH.test(path) || method === 'POST') existing.stateChanging = true;
      return existing;
    }
    const endpoint = {
      method,
      path,
      type,
      params: [...new Set(params)],
      stateChanging: method === 'POST' || DESTRUCTIVE_PATH.test(path)
    };
    endpoints.set(key, endpoint);
    return endpoint;
  };

  const addRisk = (risk) => {
    const key = risk.id + '|' + risk.endpoint;
    if (seenRisk.has(key)) return;
    seenRisk.add(key);
    risks.push(risk);
  };

  for (const page of pages) {
    linkCount += page.links.length;
    for (const link of page.links) {
      let parsed;
      try {
        parsed = new URL(link);
      } catch {
        continue;
      }
      const params = [...parsed.searchParams.keys()];
      const endpoint = addEndpoint('GET', link, 'link', params);

      if (DESTRUCTIVE_PATH.test(parsed.pathname) && params.length) {
        addRisk({
          id: 'logic.destructive-get',
          title: 'إجراء حساس عبر رابط GET',
          detail:
            'الرابط ده بيفتح مسار اسمه بيوحي بعملية حساسة (' +
            cleanText(parsed.pathname) +
            ') وبياخد معاملات في العنوان. أي صورة أو رابط في صفحة تانية يقدر يشغّله.',
          endpoint: endpoint.path,
          questions: [
            'هل العملية دي بتتأكد من صلاحية المستخدم على السيرفر، مش في الصفحة بس؟',
            'لو حد فتح الرابط ده من بريد أو صورة، هيحصل الإجراء؟ ولو أيوة، إزاي بتمنع CSRF؟',
            'هل فيه تأكيد (خطوة تانية) قبل التنفيذ؟'
          ]
        });
      }

      for (const param of params) {
        if (ID_PARAM.test(param)) {
          const value = parsed.searchParams.get(param) || '';
          if (/^\d+$/.test(value)) {
            addRisk({
              id: 'logic.sequential-id',
              title: 'معرّف رقمي في العنوان',
              detail:
                'المعامل ' + cleanText(param) + ' قيمته رقم متسلسل. لو الأرقام دي متتالية، أي حد يقدر يجرّب اللي جنبها.',
              endpoint: endpoint.path,
              questions: [
                'هل السيرفر بيتحقق إن المستخدم الحالي مسموح له بالمعرّف ده؟',
                'لو غيّرت الرقم في العنوان، بتشوف بيانات حد تاني؟ (جرّب بحسابين تجريبيين)',
                'هل الأرقام بتتوقعها بسهولة (تسلسل) ولا عشوائية؟'
              ]
            });
          }
        }
      }
    }

    for (const form of page.forms) {
      formCount += 1;
      const endpoint = addEndpoint(form.method, form.action, 'form', form.inputs.map((input) => input.name));

      const hidden = form.inputs.filter((input) => input.type === 'hidden');
      const money = form.inputs.filter((input) => MONEY_FIELD.test(input.name) || MONEY_FIELD.test(input.type));
      const role = form.inputs.filter((input) => ROLE_FIELD.test(input.name));

      if (money.length) {
        addRisk({
          id: 'logic.money-from-client',
          title: 'حقل مبلغ أو سعر جاي من المتصفح',
          detail:
            'الفورم بيبعت ' +
            money.map((input) => cleanText(input.name)).join('، ') +
            '. لو السيرفر بياخد الرقم ده زي ما هو، المشتري بيقدر يغيّره.',
          endpoint: endpoint.path,
          questions: [
            'هل السيرفر بيحسب السعر من بياناته هو (المنتج والكمية)، ولا بياخد الرقم من الطلب؟',
            'جرّب تعديل الرقم في الطلب بـ Burp أو devtools: هل السعر اتغيّر في الحفظ؟',
            'هل الخصومات بتتحقق على السيرفر قبل التطبيق؟'
          ]
        });
      }

      if (role.length) {
        addRisk({
          id: 'logic.role-from-client',
          title: 'حقل صلاحية أو دور جاي من المتصفح',
          detail:
            'الفورم بيبعت ' + role.map((input) => cleanText(input.name)).join('، ') + '. لو القيمة دي بتتحفظ من غير تحقق، أي مستخدم يقدر يرفع صلاحيته.',
          endpoint: endpoint.path,
          questions: [
            'هل السيرفر بيرفض تغيير الدور لو المستخدم مش أدمن؟',
            'جرّب تبعت role=admin من حساب عادي: هل الطلب اترفض؟',
            'هل فيه تحقق مزدوج (middleware) على كل المسارات اللي بتغيّر الدور؟'
          ]
        });
      }

      if (hidden.length) {
        addRisk({
          id: 'logic.hidden-fields',
          title: 'حقول مخفية بتتحكم في القرار',
          detail:
            'الفورم فيه ' +
            hidden.length +
            ' حقل مخفي (' +
            hidden.slice(0, 5).map((input) => cleanText(input.name)).join('، ') +
            '). الحقول دي مش سر — أي حد يفتح devtools بيشوفها ويعدّلها.',
          endpoint: endpoint.path,
          questions: [
            'أي حقل مخفي بيأثر على السعر أو الصلاحية أو الحالة؟ لازم يتحقق على السيرفر.',
            'هل الحقل المخفي بيستخدم كتوقيع (hash) للتحقق من عدم التعديل؟'
          ]
        });
      }

      if (form.method === 'POST' && !form.hasCsrfToken) {
        addRisk({
          id: 'logic.no-csrf-token',
          title: 'فورم POST بدون توكن CSRF',
          detail: 'مفيش حقل توكن في الفورم. لو الموقع بيعتمد على الكوكيز بس، موقع تاني يقدر يبعت الفورم باسم المستخدم.',
          endpoint: endpoint.path,
          questions: [
            'هل الحماية من CSRF موجودة في ترويسة (SameSite=Lax/Strict) بدل التوكن؟',
            'جرّب ترسل نفس الطلب من صفحة على دومين تاني (بدون كوكيز) — هل اتنفذ؟'
          ]
        });
      }

      if (form.inputs.some((input) => input.required)) {
        addRisk({
          id: 'logic.frontend-validation',
          title: 'تحقق من المدخلات في الواجهة بس',
          detail:
            'الفورم فيه حقول required/pattern. دي بتوقف المستخدم العادي، ومش بتمنع أي حد بيبعت الطلب مباشرة.',
          endpoint: endpoint.path,
          questions: [
            'هل السيرفر بيرفض نفس القيم الغلط لو اتبعتت مباشرة (بدون المتصفح)؟',
            'جرّب تبعت قيمة فاضية أو نص في حقل رقمي: هل اترفضت؟'
          ]
        });
      }
    }
  }

  return {
    endpoints: [...endpoints.values()].sort((a, b) => a.path.localeCompare(b.path)),
    risks,
    stats: { pages: pages.length, forms: formCount, links: linkCount }
  };
}
