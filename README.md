# مِرصاد — Mirsad

**كل فاحص أمني بيقولك إن الترويسة ناقصة. مِرصاد بيقولك معناها إيه، وخطرها إيه، والكود اللي يحلها، وإزاي تتأكد إنها اتحلت — بالعربي، في ملف واحد تسلّمه لصاحب الموقع.**

**شوف شكل التقرير:** https://mirsad-demo-279331076.deed.page/ — صفحة تجربة بتفتح على تقرير جاهز عشان تشوف شكل النتيجة بالعربي. الأداة نفسها بتشتغل عندك.

**[English version below ↓](#english)**

## جرّبه في تلت سطور

```bash
git clone https://github.com/engineerahmedmansouri-cell/mirsad && cd mirsad
node bin/mirsad.js scan https://example.com --html report.html
open report.html     # لينكس: xdg-open report.html — ويندوز: start report.html
```

محتاج Node 20 أو أحدث. مفيش أي مكتبة تتنزّل، ولا حتى واحدة. التقرير ملف HTML واحد، بدون
جافاسكريبت وبدون أي ملف خارجي، فتقدر تبعته زي ما هو.

![تقرير مِرصاد](docs/report.png)

---

## المشكلة اللي بيحلها

كل الأدوات الموجودة بتطلع نفس الحاجة: قايمة بالإنجليزي، كل سطر فيها "الترويسة دي ناقصة".
صاحب الموقع بيقرا القايمة، ومش فاهم يعني إيه، ولا بيعرف يعمل إيه، فبيسيبها.

مِرصاد بيبدأ من النقطة اللي كلهم بيقفوا عندها. كل نتيجة فيها أربع حاجات:

1. **يعني إيه** — شرح بالعربي المفهوم، من غير مصطلحات.
2. **الخطر** — إيه اللي يحصل فعلاً لو حد استغلها.
3. **الحل** — كود جاهز للنسخ لـ nginx و Apache و Vercel و Netlify و Cloudflare، أو للكود نفسه.
4. **إزاي تتأكد إن الحل اشتغل** — أمر واحد أو خطوة واحدة في المتصفح.

![تقرير مِرصاد](docs/report.png)

## تجربة من غير تنزيل

`web/` صفحة واحدة تشتغل من المتصفح. أول حاجة فيها **تقرير كامل** لموقع تجريبي مرفق مع المستودع
(`fixtures/demo-site`)، متولّد مسبقاً بـ `npm run build:demo` وموجود كملف: أول زيارة بتشوف تقرير
حقيقي في ثانية، من غير ما تفحص أي حاجة ومن غير أي طلب شبكة.

بعد كده فيه فحص اختياري لموقعك، وبشروط:

- **مفيش أي جلب من سيرفر.** الصفحة ملف ساكن. أي فحص بيشتغل في متصفح الزائر: استعلامات DNS عامة
  لسجلات البريد، وطلب واحد لـ HTTPS. الطلب طلب الزائر، والقواعد اللي بتحكمه هي قواعد متصفحه.
- **الفحص الحقيقي مقفول** لحد ما الزائر يعلّم على "الموقع ده بتاعي أو عندي إذن بفحصه"، وبعدها بس
  يتفتح حقل العنوان.
- **الوحدة النشطة مش موجودة في الصفحة** أصلاً، مش مقفولة — مش مبنية في نسخة المتصفح.
- **مفيش تخزين ولا لوج ولا إرسال**: مفيش localStorage، ولا تحليلات، ولا إرسال للهدف أو للنتايج لأي
  مكان. الصفحة دي ملف واحد يشتغل حتى من `file://`.

النسخة اللي على GitHub Pages بتتولد بـ `npm run build:web` (ملف واحد، 148 كيلوبايت، بدون أي طلب خارجي
غير Cloudflare DNS).

## أوامر تانية

```bash
# تقرير بالاسم اللي انت عايزه
node bin/mirsad.js scan example.com --html report.html --json report.json

# للـ CI: يرجّع كود خروج 1 لو فيه حاجة عالية أو أعلى
node bin/mirsad.js scan https://example.com --fail-on high --sarif results.sarif

# تقرير لـ Excel
node bin/mirsad.js scan https://example.com --csv report.csv

# فحص سريع للترويسات والشهادة بس
node bin/mirsad.js scan https://example.com --only headers,tls,cookies

# إيه كل الفحوص الموجودة؟
node bin/mirsad.js checks
```

## بيفحص إيه

| المجموعة | اللي بيتفحص |
| --- | --- |
| `headers` | CSP (جودة السياسة مش وجودها بس، وسواء كانت في ترويسة أو في وسم meta)، HSTS، الحماية من التضمين، nosniff، Referrer، Permissions-Policy، COOP، تحويل HTTP لـ HTTPS |
| `tls` | صلاحية الشهادة وانتهاؤها، TLS 1.0/1.1، حزم التشفير الضعيفة، وتقدير حرفي للاتصال |
| `cookies` | Secure و HttpOnly و SameSite والعمر الطويل |
| `paths` | .git، .env، .svn، النسخ الاحتياطية، source maps، عرض المجلدات، phpinfo، نقاط التشخيص، security.txt |
| `discovery` | قايمة مسارات مدمجة (أكتر من 200 مسار) مع مقارنة بصفحة الخطأ الحقيقية، وإشارات لوحة التحكم في ملفات الجافاسكريبت العامة |
| `ports` | 21 منفذ شائع، بفحص اتصال TCP واحد لكل منفذ |
| `data` | قراءة مجهولة من قاعدة البيانات بالمفتاح العام اللي الموقع بيحمّله: يسأل كل جدول عن عدد صفوفه بس، من غير جلسة ومن غير ما ينزّل صف |
| `secrets` | مفاتيح AWS و Google و Stripe و Supabase و OpenAI و Anthropic و GitHub و Slack والمفاتيح الخاصة، ونصوص عشوائية عالية العشوائية — كلها مقنّعة في التقرير |
| `cors` | عكس الـ Origin، قبول null، النجم مع credentials |
| `info` | إصدارات السيرفر والإطار، ورسائل الخطأ المفصلة |
| `assets` | محتوى مختلط، نماذج على http، سكربتات خارجية بدون SRI |
| `email` | SPF و DMARC و DKIM و DNSSEC |
| `wordpress` | تعداد المستخدمين، readme.html، XML-RPC، REST API |
| `cve` | مطابقة إصدارات التقنيات المكتشفة مع مكتبة CVEs |
| `crawl` | زحف وخريطة الموقع وأسئلة المراجعة اليدوية |
| `related` | جرد النطاقات المرتبطة من سجلات الشهادات و DNS عام (سلبي، من غير تخمين) |
| `active` | كشف حقن SQL (مقفول افتراضياً، ومحتاج تفويض صريح) |

## التغطية مقابل OWASP

في `docs/owasp-coverage.md` خريطة كاملة لكل بنود **WSTG v4.2** (104 بند) وفصول **ASVS 4.0.3**:
كل بند يا إما ليه فحص بيغطيه، أو مكتوب "جزئي" مع الجزء الناقص، أو "غير مغطى" مع السبب، أو
"خارج النطاق" مع السبب. الحالة الحالية: 20 مغطى، 27 جزئي، 18 غير مغطى، 39 خارج النطاق.

```bash
node bin/mirsad.js coverage      # الملخص
```

الخريطة مش ورق: `docs/coverage.json` هو المصدر، والملف بيتولّد منه بـ `npm run coverage`، والـ CI
بيفشل لو فحص جديد اتضاف من غير ما يتربط ببند، أو لو الملف اتنسى يتولّد. يعني الخريطة مبتقدمش
بصمت.

اللي بره النطاق مش نقص مخفي: أي حاجة محتاجة جلسة مسجّلة، أو حقن، أو تعديل بيانات، أو وصول للسيرفر
مكتوبة بالاسم وسببها في نفس الجدول.

## القوالب: دي النقطة

الفحوص مش قايمة ثابتة في الكود. كل فحص ملف JSON في `templates/`. عايز تضيف فحص؟ اكتب ملف، وشغّل الأداة.

```json
{
  "id": "template.my-check",
  "title": "ملف إعداد مكشوف",
  "category": "paths",
  "severity": "medium",
  "request": { "method": "GET", "path": "/config.json" },
  "match": { "status": [200], "bodyContains": ["\"apiKey\""], "bodyNotContains": ["<html"] },
  "explain": "شرح المشكلة بالعربي.",
  "risk": "الخطر.",
  "fix": { "nginx": "deny all;", "app": "امسح الملف." },
  "verify": "إزاي تتأكد."
}
```

المحرّك بيرفض أي قالب فيه: مسار كامل لدومين تاني، أو `..`، أو POST، أو تعبير نمطي،
أو شرح قصير، أو مفتاح مش معروف. السبب إن القوالب بتيجي من ناس بره المستودع، والتعبير النمطي
من مصدر خارجي طريقة سهلة لتعليق الأداة على صفحة المهاجم. التفاصيل في `templates/README.md`.

دي أهم حاجة في المشروع: الأداة اللي الناس تقدر توسّعها هي اللي بتعيش.

## مكتبة CVE

`cve/library.json` مش مكتوب بالإيد. `scripts/sync-cve.mjs` بيسحب كل ثغرة من **NVD API v2**
(الخطورة، نطاق الإصدارات، المراجع) وبيعلّم اللي موجود في **CISA KEV** (يعني اتستغلت فعلياً)،
وبيدمجها مع الشرح العربي اللي في `cve/watchlist.json`.

```bash
node scripts/sync-cve.mjs                 # تحديث المكتبة
NVD_API_KEY=xxx node scripts/sync-cve.mjs # أسرع (NVD بيسمح 5 طلبات كل 30 ثانية بدون مفتاح)
node bin/mirsad.js cve CVE-2021-41773     # استعلام مباشر عن ثغرة
```

المكتبة دي **مختارة ومتنامية**، مش محاولة لتغطية كل الثغرات. بتغطي التقنيات اللي موقع صغير
بيشغّلها فعلاً: WordPress وبعض إضافاته، PHP، Apache، nginx، jQuery، Bootstrap، lodash، Moment.
المطابقة بتحصل بس لما الإصدار يتقري فعلاً من الموقع. لو الموقع بيخفي إصداره، مفيش مطابقة —
وده أفضل من إننا نخمّن ونطلع ثغرة غلط.

## خريطة الموقع وأسئلة المراجعة

`--crawl` (شغال افتراضياً) بيزحف لحد 10 صفحات، بيرسم الفورمات والمعاملات، وبيطلع قايمة أسئلة
لمن بيفحص: هل السعر بيتحسب على السيرفر؟ هل الدور بيتحقق منه؟ هل المعرّف بتاع حد تاني بيتفتح؟
هل العملية الحساسة ليها تأكيد؟

القسم ده في التقرير **مش نتائج**، ومكتوب فيه كده صريح. الأداة مش بتقرا كود السيرفر، فمش ممكن
تحكم لو السعر بيتحقق ولا لأ. اللي تعمله إنها تشاور على المكان الصح وتسأل السؤال الصح.

## النطاقات المرتبطة

```bash
node bin/mirsad.js scan https://example.com --related            # جرد بس، من غير أي اتصال
node bin/mirsad.js scan https://example.com --related-scan       # جرد + فحص خفيف لأول 5 أسماء
```

`--related` بيجمع أسماء النطاقات الفرعية من مصادر سلبية بس: سجلات الشهادات العامة (كل شهادة
بتتصدر بتسجّل اسمها علن) وبيانات DNS عامة. مفيش تخمين أسماء بكلمة، ومفيش محاولة نقل منطقة
DNS (AXFR)، ومفيش أي اتصال بالأسماء دي. البحث محصور في اسم النطاق اللي انت حددته، مش النطاق
الأساسي المسجّل — عشان موقع على استضافة مشتركة ميسحبش جيران صاحبه.

الجرد بيظهر في التقرير كجدول منفصل عن النتائج: العناوين، حالة HTTPS، عنوان الصفحة، وملاحظات.
وجود نطاق مش مشكلة، وغيابه مش دليل على إنه مش موجود — عشان كده القسم ده مش نتائج ومش داخل في
التقدير. الفحص الخفيف بيشتغل بس لما تطلبه بـ `--related-scan`، وبحد أقصى 5 أسماء افتراضياً.

## الوحدة النشطة (كشف حقن)

مقفولة افتراضياً. مش هتشتغل غير لما تحدد النطاق بنفسه:

```bash
node bin/mirsad.js scan https://my-site.com --active --authorized-for my-site.com
```

قبل ما تشتغل بتطبع اللي هتعمله بالظبط، وبتستنى تأكيد. اللي بتعمله: علامة تنصيص واحدة، وزوج
شروط منطقية (`AND 1=1` / `AND 1=2`) على معاملات موجودة في روابط الموقع نفسه — بحد أقصى 6 معاملات.
اللي مش بتعمله: UNION، أوامر مكدسة، استخراج بيانات، كتابة، أو أي حاجة بتغيّر حالة.

نتايجها احتمالية، والتقرير بيقول كده. اختلاف في الرد ممكن يكون بسبب كاش أو إعلان أو توكن عشوائي.

## الأداة نفسها محمية

أداة أمنية بتتقرا من ناس أمنيين، فالكود نفسه لازم يبقى سليم:

- **الهدف بيتحقق ويتطبّع** قبل أي طلب: http/https بس، مفيش بيانات دخول في العنوان، ومفيش حروف تحكم.
- **العناوين الخاصة والـ loopback محجوبة افتراضياً** — النطاق بيتحول لـ IP ويتفحص قبل الطلب. الحل في `--allow-private`.
- **حد أقصى لحجم الرد والمهلة** لكل طلب، فسيرفر مش قادر يغرق الأداة.
- **التحويلات بتتتبع بس على نفس النطاق**، وبحد أقصى 3 قفزات.
- **حد للمعدل** لكل طلب (افتراضي 4 في الثانية) وحد للطلبات المتزامنة.
- **robots.txt محترم** في فحص المسارات والزحف والقوالب. المسار اللي ممنوع بيتخطى، والتقرير بيقول كده.
- **الأسرار مبتتكتبش كاملة** في أي مكان: التقرير بيوري أول 4 حروف وآخر 4 وبس.
- **التقرير من غير جافاسكريبت خالص**، وكل حاجة جاية من الموقع بتتعمّل لها escape قبل ما تدخل HTML،
  والحروف اللي بتقلب اتجاه النص العربي بتتشال.
- **مفيش أي مكتبة خارجية**، فمفيش سلسلة توريد تتخترق.

## هو بيحترم إيه ومش بيحترم إيه

بيحترم: المواقع اللي بتملكها أو عندك إذن كتابي بفحصها. مش بيشتغل على غيرها.

**اللي هو شاطر فيه:** تقرير عربي جاهز للتسليم، طبقة الحل والتحقق، قوالب يقدر أي حد يضيفها،
مطابقة CVE من مصدر رسمي، وخريطة أسئلة للمراجعة اليدوية.

**اللي بيسيبه لغيره، بمزاجه:**

- **الاستغلال الكامل والـ payloads المتقدمة**: دي شغل أدوات زي Metasploit و sqlmap، ومكانها بيئة معمل مش موقع إنتاج.
- **فحص المنافذ العميق وخدمات الشبكة**: الأداة بتفتح اتصال TCP على 21 منفذ وبس. اللي محتاج بصمة خدمة أو اكتشاف نظام تشغيل يستخدم nmap.
- **الفحص الديناميكي التفاعلي الكامل** (زي ZAP أو Burp في وضع الهجوم): الأداة مش بتعدّل طلبات ولا بتعيد إرسالها بستة أشكال. الوحدة النشطة عندها كشف حقن محدود، ومكتوب إنه محدود.
- **قاعدة ثغرات ضخمة لكل حاجة**: مكتبة الـ CVE مختارة ومتنامية، مش قاعدة بيانات.
- **فحص كود التطبيق من جوه** (SAST): أداة تانية تماماً.
- **تجاوز WAF أو إخفاء الهوية**: لو الموقع رد بمنع متكرر، الفحص بيوقف ويقولك.

## الدقة قبل التغطية

قبل الإصدار، الفحص اتشغّل على 16 هدف (11 موقع عام و5 نسخ محلية أعرف سلوكها بالظبط)، وكل نتيجة
اتأكدت بالإيد. النتايج نزلت من 288 لـ 165، و47 نتيجة وهمية اتشالت — كلها بتضييق الفحص مش بتخفيض
الخطورة. الحالة الحالية: **مفيش نتيجة وهمية معروفة على الـ16 هدف اللي اتدققوا**. ده مش وعد بدقة
عامة؛ كل هدف جديد ممكن يطلع حاجة مش متوقعة. التفاصيل الكاملة، وكل قاعدة اتغيرت وليه، في
[`docs/false-positive-audit.md`](docs/false-positive-audit.md). الأداة اللي بتشغّل التدقيق ده
موجودة في `scripts/audit-false-positives.mjs` وتقدر تشغّلها على مواقعك.

## على الخريطة

- المزيد من قوالب CVE (WordPress plugins، Drupal، Joomla، Laravel، Next.js).
- فحص أعمق لـ WordPress (إصدارات الإضافات والقوالب آلياً).
- مقارنة نتايج فحصين وتقرير فرق (اتصلح / ظهر جديد).
- كشف XSS المنعكس (نطاق محدود، بنفس بوابة الوحدة النشطة).
- تصدير PDF.
- كشف مفاتيح بيعتمد على السياق بدل العشوائية لوحدها (القاعدة العشوائية القديمة اتشالت لأنها
  كانت بتلقط base64 وأجزاء روابط).
- اكتشاف محددات DKIM من مزوّد البريد أو من ترويسة رسالة، بدل تخمين 10 أسماء.
- COOP و CORP كفحص اختياري، مش في الافتراضي.

## المساهمة والترخيص

اقرا `CONTRIBUTING.md`. للثغرات في الأداة نفسها: `SECURITY.md`.

الترخيص MIT — شوف `LICENSE`. استخدمها، عدّلها، ووزّعها، بس من غير ضمان.

---

## English

Mirsad is a read-only web security auditor that produces a report an Arabic-speaking site owner can
actually act on. Every finding carries four things: what it means in plain Arabic, the real risk, the
exact fix for your stack (nginx, Apache, Vercel, Netlify, Cloudflare, or application code), and one
line on how to verify the fix worked. That fix layer is the reason the tool exists; the check list is
the easy part.

```bash
node bin/mirsad.js scan https://example.com --html report.html --json report.json
```

No dependencies. Node 20 or newer. The report is one self-contained HTML file with no JavaScript and
no external assets, so it can be emailed to a client as-is.

**What it checks:** related hosts (passive certificate transparency and public DNS, inventory only),
security headers and CSP quality, TLS and certificate posture, cookie flags,
exposed paths (.git, .env, backups, source maps, debug endpoints), secrets in shipped JavaScript
(masked, never printed whole), CORS misconfiguration, clickjacking, information disclosure, mixed
content and SRI, SPF/DMARC/DKIM/DNSSEC, common ports, WordPress specifics, a curated CVE library
matched against detected versions, a crawl that maps endpoints and writes the business-logic
questions a human has to answer, and an opt-in injection detection module.

**What it deliberately leaves to others:** full exploitation and payload libraries, deep port and
service fingerprinting, full interactive dynamic scanning, a huge vulnerability database, source code
analysis, and anything that hides your traffic. It is a first-pass auditor for people who own the
site, not an attack platform.

**Templates are the point.** Every check is a JSON file in `templates/`. The engine validates each
one and refuses anything that could hurt the operator: no absolute URLs, no path traversal, no POST,
no regular expressions, no short explanations. The CVE library is generated from the NVD API v2 and
CISA KEV by `scripts/sync-cve.mjs`, not typed by hand.

**Mapped to the standards, not to a feature list.** `docs/owasp-coverage.md` maps all 104 OWASP
WSTG v4.2 tests and the ASVS 4.0.3 chapters: each one is covered, partially covered with the gap
named, not covered with a reason, or out of scope with a reason. The map is generated from
`docs/coverage.json` and CI fails when a new check is not mapped to it, so it cannot rot.

**Accuracy before coverage.** Before release the scanner ran against 16 targets and every finding
was checked by hand: 288 findings became 165 and the 47 known false positives were removed, all by
narrowing checks rather than lowering severities. The current state is *no known false positives
across the 16 audited targets* — not a general accuracy guarantee. The audit, and the harness that repeats it, are in
`docs/false-positive-audit.md` and `scripts/audit-false-positives.mjs`.

**The browser demo is not a scanning service.** It serves a complete pre-generated report from a
bundled fixture first, and any live check runs in the visitor's browser (public DNS questions and one
HTTPS request) after they confirm they own the site. There is no server-side fetching, no storage, no
logging and no transmission of the target or the results, and the active module is not built into the
page at all.

**Hardened by design:** target validation and private-range blocking, byte and time caps on every
request, same-host redirects only, a request rate limiter, robots.txt respected, secrets masked,
report output escaped and free of JavaScript, zero dependencies.

**Authorised use only.** Run it against sites you own or have written permission to test. The tool
prints that warning on every run, and the active module refuses to start without an explicit
`--authorized-for` flag naming the target.

MIT licensed.
