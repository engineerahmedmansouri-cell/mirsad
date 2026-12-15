#!/usr/bin/env node
// Build the OWASP coverage document from docs/coverage.json, and check that the
// map stays honest.
//
//   node scripts/build-coverage.mjs           write docs/owasp-coverage.md
//   node scripts/build-coverage.mjs --check   fail if the map is stale or wrong
//
// Two rules are enforced, and they are the point of the file:
//   1. Every check id named in the map exists in the catalog.
//   2. Every check in the catalog appears somewhere in the map.
// Rule 2 is what stops the map from rotting: add a check without saying which
// standard test it serves, and the build fails.

import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { catalog, CATEGORIES } from '../src/content/index.js';
import { CHECK_GROUPS } from '../src/scan.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const DATA = ROOT + 'docs/coverage.json';
const OUT = ROOT + 'docs/owasp-coverage.md';

const STATUS_AR = {
  covered: 'مغطى',
  partial: 'جزئي',
  'not-covered': 'غير مغطى',
  'out-of-scope': 'خارج النطاق'
};

const data = JSON.parse(await readFile(DATA, 'utf8'));
const items = data.items || [];
const errors = [];

// ---- rule 1: every referenced check exists ---------------------------------
const known = new Set([...Object.keys(catalog), ...CHECK_GROUPS, ...Object.keys(CATEGORIES)]);
for (const item of items) {
  for (const check of item.checks || []) {
    if (!known.has(check)) errors.push(item.id + ': مفيش فحص بالاسم ' + check);
  }
  if (!STATUS_AR[item.status]) errors.push(item.id + ': حالة غير معروفة ' + item.status);
  if (item.status === 'out-of-scope' && !item.reason) errors.push(item.id + ': خارج النطاق بدون سبب مكتوب');
  if (item.status === 'not-covered' && !item.reason) errors.push(item.id + ': غير مغطى بدون سبب مكتوب');
  if (['covered', 'partial'].includes(item.status) && !(item.checks || []).length) {
    errors.push(item.id + ': مكتوب مغطى من غير أي فحص');
  }
}

// ---- rule 2: every check is mapped somewhere -------------------------------
const mapped = new Set();
for (const item of items) for (const check of item.checks || []) mapped.add(check);
for (const chapter of data.asvs || []) for (const check of chapter.checks || []) mapped.add(check);
const unmapped = Object.keys(catalog).filter((id) => !mapped.has(id));

if (unmapped.length) {
  errors.push('فحوص مش مربوطة بأي بند في الخريطة: ' + unmapped.join(', '));
}

// ---- the document ----------------------------------------------------------
const counts = { covered: 0, partial: 0, 'not-covered': 0, 'out-of-scope': 0 };
for (const item of items) counts[item.status] += 1;

const byGroup = new Map();
for (const item of items) {
  if (!byGroup.has(item.group)) byGroup.set(item.group, []);
  byGroup.get(item.group).push(item);
}

const cell = (value) => String(value ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
const code = (value) => (value ? '`' + cell(value) + '`' : '');

let markdown = `# تغطية OWASP — WSTG و ASVS

الملف ده بيتولّد من \`docs/coverage.json\` بالأمر \`npm run coverage\`. أي فحص جديد في الأداة لازم
يتربط ببند هنا، وإلا الـ CI بيفشل — عشان الخريطة متبقى قديمة بصمت.

المعايير: **OWASP Web Security Testing Guide v4.2** و **OWASP Application Security Verification
Standard 4.0.3**. الأرقام بتاعة البنود هي بتاعة المعيار. الوصف العربي ملخّص من عندي، مش ترجمة رسمية.

**الحالة الحالية: ${counts.covered} مغطى، ${counts.partial} جزئي، ${counts['not-covered']} غير مغطى، ${counts['out-of-scope']} خارج النطاق — من ${items.length} بند.**

القراءة الصح للجدول: "مغطى" معناه إن الفحص بيرصد الحالة دي على موقع شغال من بره. "جزئي" معناه إن
جزء من البند بس اللي بيتفحص، والجزء الناقص مكتوب. "خارج النطاق" معناه إن البند محتاج حاجة مش من
حق أداة قراءة فقط — جلسة مسجّلة، أو حقن، أو تعديل بيانات — والسبب مكتوب في كل سطر.

## الملخص

| المجموعة | البنود | مغطى | جزئي | غير مغطى | خارج النطاق |
| --- | --- | --- | --- | --- | --- |
`;

for (const [group, list] of byGroup) {
  const row = { covered: 0, partial: 0, 'not-covered': 0, 'out-of-scope': 0 };
  for (const item of list) row[item.status] += 1;
  markdown += `| ${cell(group)} | ${list.length} | ${row.covered} | ${row.partial} | ${row['not-covered']} | ${row['out-of-scope']} |\n`;
}

markdown += `\n## التفاصيل\n`;

for (const [group, list] of byGroup) {
  markdown += `\n### ${cell(group)}\n\n`;
  markdown += `| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |\n| --- | --- | --- | --- | --- |\n`;
  for (const item of list) {
    const checks = (item.checks || []).map(code).join(' ');
    markdown += `| ${cell(item.id)} | ${cell(item.title_ar)} | ${STATUS_AR[item.status]} | ${checks || '—'} | ${cell(item.reason || item.note || '')} |\n`;
  }
}

markdown += `
## بنود ASVS

خريطة على مستوى فصول ASVS 4.0.3، لأن كل بند فيها بيغطي مجموعة متطلبات. الفصل اللي بيتغطى جزئياً
مكتوب فيه المتطلبات اللي بتتفحص فعلاً.

| الفصل | الحالة | اللي بتغطيه الأداة | ملاحظة |
| --- | --- | --- | --- |
`;

for (const chapter of data.asvs || []) {
  markdown += `| ${cell(chapter.id)} | ${STATUS_AR[chapter.status]} | ${(chapter.checks || []).map(code).join(' ') || '—'} | ${cell(chapter.reason || chapter.note || '')} |\n`;
}

markdown += `
## اللي الأداة مش بتعمله، والسبب

- **أي حاجة محتاجة تسجيل دخول أو حساب.** فحص الصلاحيات، و IDOR، وتصعيد الامتيازات، ودورة حياة
  الجلسة، وإعادة تعيين كلمة المرور — كلها محتاجة جلسة حقيقية وأدوار مختلفة. أداة قراءة فقط مش
  بتسجّل دخول ولا بتنشئ حسابات، والقرار هنا قرار تصميم مش نقص في التنفيذ.
- **أي حاجة محتاجة حقن.** XSS، وتنفيذ أوامر، و XXE، وتضمين الملفات، و SQL injection بنوع استخراج
  بيانات — كلها محتاجة إرسال payloads بتعدّل الطلب. الاستثناء الوحيد هو وحدة كشف حقن SQL اللي
  بتشتغل بتفويض صريح وبتقرا الرد بس.
- **أي حاجة بتغيّر بيانات على السيرفر.** رفع ملفات، وحذف، واختبار تدفق الشراء، وتجربة كلمات المرور.
- **أي حاجة محتاجة وصول للسيرفر أو للشبكة.** إعدادات نظام التشغيل، وصلاحيات الملفات، وفحص البنية
  التحتية من جوه.

## إزاي تضيف بند

1. ضيف البند في \`docs/coverage.json\` بالحالة والفحص اللي بيغطيه.
2. \`npm run coverage\` — بيتحقق ويكتب الملف ده.
3. لو الحالة "جزئي"، اكتب الجزء الناقص في \`reason\`. الجملة دي هي اللي بتفرق بين خريطة صادقة
   وقايمة تسويقية.
`;

if (process.argv.includes('--check')) {
  if (errors.length) {
    for (const error of errors) console.error('✗ ' + error);
    process.exitCode = 1;
  } else {
    let existing = '';
    try {
      existing = await readFile(OUT, 'utf8');
    } catch {
      existing = '';
    }
    if (existing !== markdown) {
      console.error('✗ docs/owasp-coverage.md مش مطابق لـ coverage.json. شغّل: npm run coverage');
      process.exitCode = 1;
    } else {
      console.log(
        '✓ الخريطة سليمة: ' +
          items.length +
          ' بند، ' +
          counts.covered +
          ' مغطى، ' +
          counts.partial +
          ' جزئي، ' +
          counts['out-of-scope'] +
          ' خارج النطاق'
      );
    }
  }
} else if (errors.length) {
  for (const error of errors) console.error('✗ ' + error);
  process.exitCode = 1;
} else {
  await writeFile(OUT, markdown, 'utf8');
  console.log('اتكتب: docs/owasp-coverage.md (' + items.length + ' بند)');
}
