// Argument parsing. No dependencies, and every value is validated here so the
// rest of the program can trust what it gets.

export const USAGE = `مِرصاد — فاحص أمني للمواقع، قراءة فقط.

الاستخدام:
  mirsad scan <url> [خيارات]      فحص موقع وإنتاج تقرير
  mirsad checks                   عرض كل الفحوص المتاحة
  mirsad cve <CVE-ID>             استعلام مباشر عن ثغرة من NVD + CISA KEV
  mirsad coverage                 ملخص تغطية OWASP WSTG و ASVS
  mirsad --help                   المساعدة
  mirsad --version                الإصدار

خيارات الفحص:
  --html <file>        مسار تقرير HTML (افتراضي: mirsad-report-<host>-<date>.html)
  --json <file>        مسار تقرير JSON (استخدم - للطباعة على stdout)
  --only <list>        شغّل مجموعات محددة فقط: headers,tls,cookies,paths,secrets,data,cors,info,assets,email
  --skip <list>        استثنِ مجموعات من الفحص
  --timeout <sec>      مهلة كل طلب بالثواني (افتراضي 12)
  --rate <n>           أقصى عدد طلبات في الثانية (افتراضي 4، الحد الأقصى 20)
  --concurrency <n>    أقصى طلبات متزامنة (افتراضي 3، الحد الأقصى 8)
  --no-paths           بدون فحص المسارات المكشوفة
  --no-discovery       بدون فحص المسارات الإضافية (القايمة المدمجة)
  --no-ports           بدون فحص المنافذ
  --no-crawl           بدون زحف وخريطة الموقع
  --no-cve-live        بدون سؤال قاعدة NVD عن إصدارات المكونات
  --cve-max-queries N  حد استعلامات NVD في الفحص الواحد (افتراضي 8)
  --related            ابحث عن نطاقات مرتبطة (سجلات شهادات + DNS عام) واعمل جرد من غير اتصال
  --related-scan       اتصل بالنطاقات المرتبطة المكتشفة وافحصها فحصاً خفيفاً (حد أقصى 5 افتراضياً)
  --related-max <n>    أقصى عدد نطاقات يتم الاتصال بها (1-20)
  --no-cve             بدون مطابقة مكتبة CVE
  --no-wp              بدون فحص WordPress
  --sarif <file>       تقرير SARIF (لـ CI)
  --csv <file>         تقرير CSV (لـ Excel)
  --no-dns             بدون فحص سجلات البريد (SPF/DMARC/DKIM/DNSSEC)
  --allow-private      السماح بفحص عنوان داخلي أو محلي (افتراضياً ممنوع)

الوحدة النشطة (كشف حقن فقط، مقفولة افتراضياً):
  --active                شغّل الفحص النشط
  --authorized-for <host> النطاق اللي انت مصرّح بفحصه. لازم يطابق الهدف بالحرف
  --yes                   تخطي تأكيد التشغيل (مقبول فقط مع --authorized-for)

خيارات عامة:
  --fail-on <severity> كود الخروج 1 لو فيه نتيجة بهذا المستوى أو أعلى (critical,high,medium,low)
  --no-color           بدون ألوان في الطرفية
  --quiet              بدون شعار ولا تقدم
  --lang <ar|en>       لغة الطرفية (التقرير عربي دايماً)

أمثلة:
  mirsad scan https://example.com
  mirsad scan example.com --html report.html --json report.json
  mirsad scan https://example.com --only headers,tls,cookies
  mirsad scan https://example.com --active --authorized-for example.com --yes
`;

/**
 * @typedef {Object} ParsedArgs
 * @property {string} command
 * @property {string} [target]
 * @property {Record<string, any>} options
 * @property {string[]} errors
 */

/**
 * @param {string[]} argv
 * @returns {ParsedArgs}
 */
export function parseArgs(argv) {
  const args = [...argv];

  // The command is the first bare word, and only if it is a known command.
  // Anything else bare is the target.
  let command = 'help';
  if (['scan', 'checks', 'cve', 'coverage'].includes(args[0])) {
    command = args.shift();
  } else if (args.length && !args[0].startsWith('-')) {
    command = 'scan';
  }
  if (args.includes('--help') || args.includes('-h')) {
    return { command: 'help', target: undefined, options: {}, errors: [] };
  }
  if (args.includes('--version') || args.includes('-v')) {
    return { command: 'version', target: undefined, options: {}, errors: [] };
  }
  /** @type {Record<string, any>} */
  const options = {
    html: null,
    json: null,
    only: [],
    skip: [],
    timeout: 12,
    rate: 4,
    concurrency: 3,
    paths: true,
    discovery: true,
    ports: true,
    crawl: true,
    related: false,
    relatedScan: false,
    relatedMax: 5,
    cve: true,
    cveLive: true,
    cveMaxQueries: 8,
    wp: true,
    sarif: null,
    csv: null,
    dns: true,
    allowPrivate: false,
    active: false,
    authorizedFor: null,
    yes: false,
    failOn: null,
    color: true,
    quiet: false,
    lang: 'ar'
  };
  /** @type {string[]} */
  const errors = [];
  /** @type {string|undefined} */
  let target;

  const takeValue = (index, flag) => {
    const value = args[index + 1];
    if (value === undefined || value.startsWith('--')) {
      errors.push('الخيار ' + flag + ' محتاج قيمة.');
      return null;
    }
    return value;
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!arg.startsWith('-')) {
      if (!target) target = arg;
      else errors.push('هدف إضافي غير متوقع: ' + arg);
      continue;
    }

    switch (arg) {
      case '--html': {
        const value = takeValue(i, '--html');
        if (value) options.html = value;
        i += 1;
        break;
      }
      case '--json': {
        const value = takeValue(i, '--json');
        if (value) options.json = value;
        i += 1;
        break;
      }
      case '--only': {
        const value = takeValue(i, '--only');
        if (value) options.only = value.split(',').map((item) => item.trim()).filter(Boolean);
        i += 1;
        break;
      }
      case '--skip': {
        const value = takeValue(i, '--skip');
        if (value) options.skip = value.split(',').map((item) => item.trim()).filter(Boolean);
        i += 1;
        break;
      }
      case '--timeout': {
        const value = takeValue(i, '--timeout');
        const number = Number(value);
        if (!Number.isFinite(number) || number < 1 || number > 60) errors.push('--timeout لازم يكون رقم بين 1 و 60.');
        else options.timeout = number;
        i += 1;
        break;
      }
      case '--rate': {
        const value = takeValue(i, '--rate');
        const number = Number(value);
        if (!Number.isFinite(number) || number <= 0 || number > 20) errors.push('--rate لازم يكون رقم بين 0.5 و 20.');
        else options.rate = number;
        i += 1;
        break;
      }
      case '--concurrency': {
        const value = takeValue(i, '--concurrency');
        const number = Number(value);
        if (!Number.isInteger(number) || number < 1 || number > 8) errors.push('--concurrency لازم يكون رقم صحيح بين 1 و 8.');
        else options.concurrency = number;
        i += 1;
        break;
      }
      case '--no-paths':
        options.paths = false;
        break;
      case '--no-discovery':
        options.discovery = false;
        break;
      case '--no-ports':
        options.ports = false;
        break;
      case '--no-crawl':
        options.crawl = false;
        break;
      case '--no-cve-live':
        options.cveLive = false;
        break;
      case '--cve-max-queries':
        options.cveMaxQueries = Math.max(0, Number(args[++index]) || 0);
        break;
      case '--related':
        options.related = true;
        break;
      case '--related-scan':
        options.related = true;
        options.relatedScan = true;
        break;
      case '--related-max': {
        const value = takeValue(i, '--related-max');
        const number = Number(value);
        if (!Number.isInteger(number) || number < 1 || number > 20) errors.push('--related-max لازم يكون رقم صحيح بين 1 و 20.');
        else options.relatedMax = number;
        i += 1;
        break;
      }
      case '--no-cve':
        options.cve = false;
        break;
      case '--no-wp':
        options.wp = false;
        break;
      case '--sarif': {
        const value = takeValue(i, '--sarif');
        if (value) options.sarif = value;
        i += 1;
        break;
      }
      case '--csv': {
        const value = takeValue(i, '--csv');
        if (value) options.csv = value;
        i += 1;
        break;
      }
      case '--active':
        options.active = true;
        break;
      case '--authorized-for': {
        const value = takeValue(i, '--authorized-for');
        if (value) options.authorizedFor = value.trim().toLowerCase();
        i += 1;
        break;
      }
      case '--yes':
      case '-y':
        options.yes = true;
        break;
      case '--no-dns':
        options.dns = false;
        break;
      case '--allow-private':
        options.allowPrivate = true;
        break;
      case '--no-color':
        options.color = false;
        break;
      case '--quiet':
        options.quiet = true;
        break;
      case '--fail-on': {
        const value = takeValue(i, '--fail-on');
        if (value && ['critical', 'high', 'medium', 'low'].includes(value)) options.failOn = value;
        else errors.push('--fail-on بيقبل: critical أو high أو medium أو low.');
        i += 1;
        break;
      }
      case '--lang': {
        const value = takeValue(i, '--lang');
        if (value === 'ar' || value === 'en') options.lang = value;
        else errors.push('--lang بيقبل ar أو en.');
        i += 1;
        break;
      }
      default:
        errors.push('خيار غير معروف: ' + arg);
    }
  }

  if (command === 'cve' && !target) {
    errors.push('اكتب رقم الثغرة. مثال: mirsad cve CVE-2021-41773');
  }

  if (command === 'scan' && !target) {
    errors.push('محتاج تحدد الموقع. مثال: mirsad scan https://example.com');
  }

  if (options.active && !options.authorizedFor) {
    errors.push(
      'الفحص النشط مش بيشتغل من غير تفويض صريح. ضيف --authorized-for <النطاق> بعد ما تتأكد إنك مالك الموقع أو عندك إذن كتابي.'
    );
  }

  if (options.yes && !options.active) {
    errors.push('--yes ملهاش معنى من غير --active.');
  }

  return { command, target, options, errors };
}
