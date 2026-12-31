// تقرير تجريبي مولّد. لتحديثه: node scripts/build-demo.mjs
export const demoReport = {
  "meta": {
    "target": "https://shop.example/",
    "host": "shop.example",
    "finalUrl": "https://shop.example/",
    "startedAt": "2026-12-31T10:50:42.415Z",
    "finishedAt": "2026-12-31T10:50:54.519Z",
    "durationMs": 12104,
    "requests": 260,
    "failedRequests": 0,
    "requestsPerSecond": 20,
    "version": "1.4.0",
    "activeModule": false,
    "templates": 7,
    "crawlPages": 3
  },
  "summary": {
    "counts": {
      "critical": 2,
      "high": 2,
      "medium": 3,
      "low": 2,
      "info": 4
    },
    "score": 16,
    "grade": "F",
    "total": 13,
    "tlsGrade": null
  },
  "findings": [
    {
      "id": "paths.env.exposed",
      "title": "ملف متغيرات البيئة مكشوف (/.env)",
      "severity": "critical",
      "category": "paths",
      "evidence": "/.env رجّع 200 (text/plain)",
      "explain": "ملف .env هو مكان مفاتيح قواعد البيانات وواجهات الدفع والبريد. وجوده على الويب معناه إن كل مفتاح جواه لازم يتعامل كمسروب.",
      "risk": "وصول مباشر لقاعدة البيانات، أو استخدام مفاتيح دفع وبريد باسمك. ده أخطر شيء ممكن يظهر في فحص.",
      "fix": {
        "nginx": "location ~ /\\.env {\n  deny all;\n  return 404;\n}",
        "apache": "<FilesMatch \"^\\.env\">\n  Require all denied\n</FilesMatch>",
        "app": "انقل المفاتيح لمتغيرات بيئة على المنصة نفسها (Vercel Environment Variables، أو ملف خارج مجلد الويب). ولو الملف كان مكشوف، بدّل كل مفتاح جواه فوراً."
      },
      "verify": "curl -s -o /dev/null -w \"%{http_code}\" https://موقعك/.env لازم يطلع 404. واتأكد إن كل مفتاح كان جواه اتغيّر.",
      "references": [
        "https://12factor.net/config"
      ]
    },
    {
      "id": "paths.git.exposed",
      "title": "مجلد .git مكشوف (/.git/HEAD)",
      "severity": "critical",
      "category": "paths",
      "evidence": "/.git/HEAD رجّع 200 (text/plain)",
      "explain": "مجلد .git هو تاريخ المشروع كامل: كل نسخة من كل ملف، وكل ما كتبته في أي كوميت، وكل ما مسحته. الموقع بيرجّعه لأي حد يطلبه.",
      "risk": "مصدر الكود بالكامل ممكن يتنزّل بأمر واحد. واللي بياخد الكود بياخد معاه أي مفتاح أو كلمة مرور كانت مكتوبة في أي وقت.",
      "fix": {
        "nginx": "location ~ /\\.(git|svn|hg) {\n  deny all;\n  return 404;\n}\nlocation ~ /\\.(env|env\\..*)$ {\n  deny all;\n  return 404;\n}",
        "apache": "<DirectoryMatch \"/\\.(git|svn|hg)\">\n  Require all denied\n</DirectoryMatch>",
        "netlify": "# ملف _headers في جذر المشروع\n/.git/*\n  status: 404\n/.env*\n  status: 404",
        "cloudflare": "WAF ثم Custom Rules: لو المسار يحتوي /.git أو /.env، نفّذ Block. طبقة تانية فوق السيرفر، مش بديل عن إصلاحه."
      },
      "verify": "اطلب المسار من جديد: curl -s -o /dev/null -w \"%{http_code}\" https://موقعك/.git/HEAD لازم يطلع 404 أو 403، مش 200.",
      "references": [
        "https://git-scm.com/book/en/v2/Git-Internals-Plumbing-and-Porcelain"
      ]
    },
    {
      "id": "cve.CVE-2020-11023",
      "title": "XSS في jQuery عبر htmlPrefilter (CVE-2020-11023)",
      "severity": "high",
      "category": "cve",
      "evidence": "jQuery 3.4.1 — https://shop.example/assets/jquery-3.4.1.min.js",
      "explain": "نفس مشكلة 3.5.0 بس من مسار تاني: تمرير HTML لـ jQuery بيعدي على htmlPrefilter اللي بيعيد كتابة الوسوم، وبعض المدخلات بتتحول لسكربت قابل للتنفيذ. الثغرة دي موجودة في كتالوج CISA KEV، يعني اتستغلت فعلياً في هجمات حقيقية مش نظرية.",
      "risk": "XSS لو الموقع بيبني HTML من مدخل مستخدم. عادةً بيتم مع CVE-2020-11022 في نفس التحديث.",
      "fix": {
        "app": "حدّث لـ jQuery 3.5.0 أو أحدث، واستخدم .text() بدل .html() لما المحتوى مش HTML."
      },
      "verify": "jQuery.fn.jquery في Console يوري 3.5.0 أو أعلى، وكل استخدامات .html() بقت على محتوى ثابت أو معقّم.",
      "references": [
        "https://blog.jquery.com/2020/04/10/jquery-3-5-0-released",
        "https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6",
        "https://jquery.com/upgrade-guide/3.5/"
      ]
    },
    {
      "id": "headers.csp.missing",
      "title": "لا توجد سياسة أمان للمحتوى (CSP)",
      "severity": "high",
      "category": "headers",
      "evidence": "لا توجد ترويسة Content-Security-Policy في رد الصفحة.",
      "explain": "سياسة CSP هي الترويسة اللي بتحدد للمتصفح منين مسموح له يحمّل سكربتات وصور وإطارات. من غيرها، المتصفح بيحمّل أي سكربت يلاقيه في الصفحة، حتى لو المهاجم قدر يحقن سطر واحد فيها.",
      "risk": "أي ثغرة XSS في الموقع بتبقى قابلة للتنفيذ على طول: سكربت المهاجم بيشتغل بصلاحيات الصفحة، ويقدر يقرا الكوكيز ويرسلها له أو يعمل أي حاجة باسم المستخدم.",
      "fix": {
        "nginx": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests\" always;",
        "apache": "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests\"",
        "vercel": "{\n  \"headers\": [\n    {\n      \"source\": \"/(.*)\",\n      \"headers\": [{ \"key\": \"Content-Security-Policy\", \"value\": \"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests\" }]\n    }\n  ]\n}",
        "netlify": "  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests",
        "cloudflare": "Rules ثم Transform Rules ثم Modify Response Header: نوع Modify، اسم الترويسة Content-Security-Policy، والقيمة نفس السياسة اللي فوق. لو بتستخدم Cloudflare Pages اكتب السياسة في ملف _headers في جذر المشروع.",
        "app": "لو الصفحة فيها سكربت أو ستايل مكتوب جوه HTML، ابدأ بالسياسة في وضع المراقبة فقط: Content-Security-Policy-Report-Only مع report-uri، وشوف التقارير أسبوع، وبعدين شدّدها."
      },
      "verify": "افتح الموقع، F12 ثم Network، اضغط على أول طلب: لازم تلاقي Content-Security-Policy في Response Headers. وفي Console مفيش رسائل Refused to execute.",
      "references": [
        "https://developer.mozilla.org/docs/Web/HTTP/CSP"
      ]
    },
    {
      "id": "cve.CVE-2020-11022",
      "title": "XSS في jQuery قبل 3.5.0 (CVE-2020-11022)",
      "severity": "medium",
      "category": "cve",
      "evidence": "jQuery 3.4.1 — https://shop.example/assets/jquery-3.4.1.min.js",
      "explain": "دوال jQuery اللي بتاخد HTML كنص (زي .html() و .append()) كانت بتشغّل سكربتات في حالات معينة حتى بعد ما اتعمل لها تعقيم. الإصلاح كان في 3.5.0.",
      "risk": "لو الموقع بيمرر أي مدخل مستخدم لـ jQuery كـ HTML، ممكن XSS. التأثير بيعتمد على الكود بتاعك، مش على jQuery لوحدها.",
      "fix": {
        "app": "حدّث jQuery لـ 3.5.0 أو أحدث (الأفضل 3.7.x). وبعد التحديث، راجع أي مكان بتحط فيه مدخل مستخدم في .html() أو .append() — التحديث بيقلل الخطر ومش بيلغيه."
      },
      "verify": "في Console: jQuery.fn.jquery لازم يوري 3.5.0 أو أعلى. ودوّر في الكود على .html( بـ متغير جاي من المستخدم.",
      "references": [
        "https://blog.jquery.com/2020/04/10/jquery-3-5-0-released",
        "https://github.com/jquery/jquery/commit/1d61fd9407e6fbe82fe55cb0b938307aa0791f77",
        "https://github.com/jquery/jquery/releases/tag/3.5.0"
      ]
    },
    {
      "id": "headers.frame.missing",
      "title": "لا توجد حماية من التضمين في إطار (clickjacking)",
      "severity": "medium",
      "category": "headers",
      "evidence": "لا X-Frame-Options ولا frame-ancestors.",
      "explain": "مفيش X-Frame-Options ولا frame-ancestors، يعني أي موقع يقدر يحط موقعك جوه iframe ويغطيه بأي حاجة.",
      "risk": "clickjacking: صفحة شفافة فوق موقعك، والمستخدم بيدوس على \"اشترك\" أو \"احذف\" وهو فاكر إنه بيدوس في مكان تاني.",
      "fix": {
        "nginx": "add_header X-Frame-Options \"DENY\" always;\nadd_header Content-Security-Policy \"frame-ancestors 'none'\" always;",
        "apache": "Header always set X-Frame-Options \"DENY\"\nHeader always set Content-Security-Policy \"frame-ancestors 'none'\"",
        "vercel": "{\n  \"headers\": [\n    {\n      \"source\": \"/(.*)\",\n      \"headers\": [{ \"key\": \"X-Frame-Options\", \"value\": \"DENY\" }]\n    }\n  ]\n}",
        "netlify": "  X-Frame-Options: DENY",
        "cloudflare": "Transform Rule: X-Frame-Options بقيمة DENY. ولو عندك CSP، ضيف frame-ancestors none جواها."
      },
      "verify": "جرّب تحط موقعك في iframe من صفحة تانية: لازم المتصفح يرفض. وفي Response Headers لازم تلاقي x-frame-options.",
      "references": [
        "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options"
      ]
    },
    {
      "id": "headers.hsts.missing",
      "title": "الترويسة HSTS غير موجودة",
      "severity": "medium",
      "category": "headers",
      "evidence": "لا توجد ترويسة Strict-Transport-Security.",
      "explain": "HSTS بتقول للمتصفح: الموقع ده متكلموش غير على HTTPS لمدة انت بتحددها. من غيرها، أول زيارة بتبدأ على HTTP لو المستخدم كتب العنوان من غير https.",
      "risk": "على شبكة واي فاي عامة، حد يقدر يعترض أول طلب ويعمل SSL stripping: يشيل التحويل لـ HTTPS ويقرا كل حاجة.",
      "fix": {
        "nginx": "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;",
        "apache": "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"",
        "vercel": "{\n  \"headers\": [\n    {\n      \"source\": \"/(.*)\",\n      \"headers\": [{ \"key\": \"Strict-Transport-Security\", \"value\": \"max-age=31536000; includeSubDomains; preload\" }]\n    }\n  ]\n}",
        "netlify": "  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        "cloudflare": "SSL/TLS ثم Edge Certificates ثم HSTS: فعّلها، max-age سنة، Include subdomains، Preload. Cloudflare بتضيفها لكل الردود."
      },
      "verify": "شغّل curl -sI https://موقعك | grep -i strict واتأكد إن max-age ظاهر. أو افتح الموقع في المتصفح واتأكد إن العنوان بقى https لوحده.",
      "references": [
        "https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"
      ]
    },
    {
      "id": "headers.nosniff.missing",
      "title": "X-Content-Type-Options غير موجودة",
      "severity": "low",
      "category": "headers",
      "evidence": "الترويسة غير موجودة.",
      "explain": "من غير nosniff، المتصفح ممكن يخمّن نوع الملف بنفسه. ملف نصي بيرفعه مستخدم ممكن المتصفح يعتبره سكربت ويشغّله.",
      "risk": "ملف مرفوع (صورة أو نص) بيتنفذ كسكربت في سياق موقعك، وده نوع XSS مش محتاج حقن في الصفحة.",
      "fix": {
        "nginx": "add_header X-Content-Type-Options \"nosniff\" always;",
        "apache": "Header always set X-Content-Type-Options \"nosniff\"",
        "vercel": "{\n  \"headers\": [\n    {\n      \"source\": \"/(.*)\",\n      \"headers\": [{ \"key\": \"X-Content-Type-Options\", \"value\": \"nosniff\" }]\n    }\n  ]\n}",
        "netlify": "  X-Content-Type-Options: nosniff",
        "cloudflare": "Transform Rule: X-Content-Type-Options بقيمة nosniff."
      },
      "verify": "curl -sI https://موقعك | grep -i x-content-type لازم يطلع nosniff.",
      "references": [
        "https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options"
      ]
    },
    {
      "id": "headers.referrer.missing",
      "title": "Referrer-Policy غير موجودة",
      "severity": "low",
      "category": "headers",
      "evidence": "لا توجد ترويسة Referrer-Policy.",
      "explain": "من غير Referrer-Policy، المتصفح بيبعت عنوان الصفحة كاملة مع كل طلب خارجي. العنوان ممكن يحتوي معرّفات أو توكنات أو مسار داخلي.",
      "risk": "تسريب معلومات: روابط داخلية، أسماء صفحات، وأحياناً توكن في الـ query بيوصل لمواقع تانية من غير ما تعرف.",
      "fix": {
        "nginx": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
        "apache": "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
        "vercel": "{\n  \"headers\": [\n    {\n      \"source\": \"/(.*)\",\n      \"headers\": [{ \"key\": \"Referrer-Policy\", \"value\": \"strict-origin-when-cross-origin\" }]\n    }\n  ]\n}",
        "netlify": "  Referrer-Policy: strict-origin-when-cross-origin",
        "cloudflare": "Transform Rule: Referrer-Policy بقيمة strict-origin-when-cross-origin."
      },
      "verify": "افتح أي رابط خارجي من موقعك، وفي تبويب Network عند الطلب الخارجي اتأكد إن Referer فيه الدومين بس مش المسار الكامل.",
      "references": [
        "https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy"
      ]
    },
    {
      "id": "discovery.path.found",
      "title": "مسار موجود (/robots.txt)",
      "severity": "info",
      "category": "paths",
      "evidence": "/robots.txt رجّع 200",
      "explain": "المسار /robots.txt موجود ورد بغير صفحة الخطأ العامة. ده مش نتيجة بحد ذاتها، لكنه جزء من خريطة الموقع اللي أي حد يقدر يشوفها.",
      "risk": "المسارات القديمة أو التجريبية بتتنسى، وبتفضل شغالة بعد ما تتقفل الحماية في المكان الأساسي.",
      "fix": {
        "app": "راجع المسار: لو مش مستخدم، امسحه. لو مستخدم، اتأكد إنه محمي بالشكل الصح."
      },
      "verify": "افتح المسار وشوف محتواه. القرار هنا قرار صاحب الموقع، مش الأداة.",
      "references": [
        "https://owasp.org/www-community/attacks/Forced_browsing"
      ]
    },
    {
      "id": "headers.permissions-policy.missing",
      "title": "Permissions-Policy غير موجودة",
      "severity": "info",
      "category": "headers",
      "evidence": "لا توجد ترويسة Permissions-Policy.",
      "explain": "Permissions-Policy بتقفل مميزات المتصفح اللي مش محتاجها: الكاميرا، الميكروفون، الموقع، الحساسات. من غيرها أي سكربت في الصفحة يقدر يطلبها.",
      "risk": "سكربت خارجي أو إعلان يقدر يطلب صلاحيات من المستخدم باسم موقعك.",
      "fix": {
        "nginx": "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=(), payment=()\" always;",
        "apache": "Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=(), payment=()\"",
        "vercel": "{\n  \"headers\": [\n    {\n      \"source\": \"/(.*)\",\n      \"headers\": [{ \"key\": \"Permissions-Policy\", \"value\": \"camera=(), microphone=(), geolocation=(), payment=()\" }]\n    }\n  ]\n}",
        "netlify": "  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()"
      },
      "verify": "curl -sI https://موقعك | grep -i permissions-policy، واتأكد إن المميزات اللي الموقع محتاجها فعلاً مش مقفولة.",
      "references": [
        "https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy"
      ]
    },
    {
      "id": "paths.security-txt.missing",
      "title": "ملف security.txt غير موجود",
      "severity": "info",
      "category": "paths",
      "evidence": "/.well-known/security.txt غير موجود.",
      "explain": "ملف /.well-known/security.txt بيقول للباحثين في الأمن: مين يتواصل معاه لو لقى ثغرة، وإزاي. من غيره، الباحث هيبعت لأي إيميل أو ينشر الثغرة.",
      "risk": "بلاغات الثغرات بتوصل لمكان غلط، أو بتتنشر علناً قبل ما تلحق تصلحها.",
      "fix": {
        "app": "اعمل ملف .well-known/security.txt فيه:\nContact: mailto:security@موقعك\nExpires: 2027-12-31T00:00:00.000Z\nPreferred-Languages: ar, en\nCanonical: https://موقعك/.well-known/security.txt"
      },
      "verify": "curl -s https://موقعك/.well-known/security.txt لازم يرجّع محتوى الملف بـ 200 و content-type نصي.",
      "references": [
        "https://www.rfc-editor.org/rfc/rfc9116"
      ]
    },
    {
      "id": "secrets.supabase.publishable",
      "title": "مفتاح Supabase عام في الكود (طبيعي)",
      "severity": "info",
      "category": "secrets",
      "evidence": "مفتاح Supabase العام داخل https://shop.example/assets/app.js — sb_p••••••••0000",
      "explain": "المفتاح (sb_p••••••••0000) من نوع sb_publishable، وده مفتاح مصمم إنه يبقى في المتصفح. وجوده مش تسريب.",
      "risk": "مفيش خطر من المفتاح نفسه. الخطر الحقيقي لو سياسات RLS مش مفعّلة على الجداول، لأن المفتاح العام بيقرا اللي السياسات بتسمح بيه.",
      "fix": {
        "app": "سيب المفتاح العام في الواجهة، وتأكد إن RLS مفعّلة على كل جدول: من Supabase ثم Authentication ثم Policies. ولو عندك جدول مفيهوش سياسة، اقفله."
      },
      "verify": "من المتصفح بمفتاح anon، جرّب تقرا جدول حساس: لازم يرجّع صفر صفوف. ولو رجّع بيانات، يبقى RLS مش مفعّلة.",
      "references": [
        "https://supabase.com/docs/guides/api/api-keys"
      ]
    }
  ],
  "notes": [
    "فحص المسارات: 219 طلب من قايمة 222 مسار، و3 مسار موجود.",
    "مكتبة CVE: 15 مدخل مفحوص مقابل 1 تقنية بإصدار مقروء. اتطابق 2 ثغرة.",
    "NVD: 1 مكوّن بإصدار مقروء، 1 منهم ليهم ثغرات معروفة. البيانات من كاش محلي بتاريخ 2026-12-31T10:28:38.902Z.",
    "الزحف: 3 صفحة، 1 فورم، 4 رابط. الخريطة دي أسئلة للمراجعة اليدوية، مش نتائج."
  ],
  "logic": {
    "endpoints": [
      {
        "method": "GET",
        "path": "https://shop.example/",
        "type": "link",
        "params": [],
        "stateChanging": false
      },
      {
        "method": "GET",
        "path": "https://shop.example/about.html",
        "type": "link",
        "params": [],
        "stateChanging": false
      },
      {
        "method": "POST",
        "path": "https://shop.example/order.php",
        "type": "form",
        "params": [
          "price",
          "name",
          "phone"
        ],
        "stateChanging": true
      },
      {
        "method": "GET",
        "path": "https://shop.example/product.html",
        "type": "link",
        "params": [
          "id"
        ],
        "stateChanging": false
      }
    ],
    "risks": [
      {
        "id": "logic.sequential-id",
        "title": "معرّف رقمي في العنوان",
        "detail": "المعامل id قيمته رقم متسلسل. لو الأرقام دي متتالية، أي حد يقدر يجرّب اللي جنبها.",
        "endpoint": "https://shop.example/product.html",
        "questions": [
          "هل السيرفر بيتحقق إن المستخدم الحالي مسموح له بالمعرّف ده؟",
          "لو غيّرت الرقم في العنوان، بتشوف بيانات حد تاني؟ (جرّب بحسابين تجريبيين)",
          "هل الأرقام بتتوقعها بسهولة (تسلسل) ولا عشوائية؟"
        ]
      },
      {
        "id": "logic.money-from-client",
        "title": "حقل مبلغ أو سعر جاي من المتصفح",
        "detail": "الفورم بيبعت price. لو السيرفر بياخد الرقم ده زي ما هو، المشتري بيقدر يغيّره.",
        "endpoint": "https://shop.example/order.php",
        "questions": [
          "هل السيرفر بيحسب السعر من بياناته هو (المنتج والكمية)، ولا بياخد الرقم من الطلب؟",
          "جرّب تعديل الرقم في الطلب بـ Burp أو devtools: هل السعر اتغيّر في الحفظ؟",
          "هل الخصومات بتتحقق على السيرفر قبل التطبيق؟"
        ]
      },
      {
        "id": "logic.hidden-fields",
        "title": "حقول مخفية بتتحكم في القرار",
        "detail": "الفورم فيه 1 حقل مخفي (price). الحقول دي مش سر — أي حد يفتح devtools بيشوفها ويعدّلها.",
        "endpoint": "https://shop.example/order.php",
        "questions": [
          "أي حقل مخفي بيأثر على السعر أو الصلاحية أو الحالة؟ لازم يتحقق على السيرفر.",
          "هل الحقل المخفي بيستخدم كتوقيع (hash) للتحقق من عدم التعديل؟"
        ]
      },
      {
        "id": "logic.no-csrf-token",
        "title": "فورم POST بدون توكن CSRF",
        "detail": "مفيش حقل توكن في الفورم. لو الموقع بيعتمد على الكوكيز بس، موقع تاني يقدر يبعت الفورم باسم المستخدم.",
        "endpoint": "https://shop.example/order.php",
        "questions": [
          "هل الحماية من CSRF موجودة في ترويسة (SameSite=Lax/Strict) بدل التوكن؟",
          "جرّب ترسل نفس الطلب من صفحة على دومين تاني (بدون كوكيز) — هل اتنفذ؟"
        ]
      },
      {
        "id": "logic.frontend-validation",
        "title": "تحقق من المدخلات في الواجهة بس",
        "detail": "الفورم فيه حقول required/pattern. دي بتوقف المستخدم العادي، ومش بتمنع أي حد بيبعت الطلب مباشرة.",
        "endpoint": "https://shop.example/order.php",
        "questions": [
          "هل السيرفر بيرفض نفس القيم الغلط لو اتبعتت مباشرة (بدون المتصفح)؟",
          "جرّب تبعت قيمة فاضية أو نص في حقل رقمي: هل اترفضت؟"
        ]
      }
    ],
    "stats": {
      "pages": 3,
      "forms": 1,
      "links": 4
    }
  },
  "related": null,
  "detected": [
    {
      "technology": "jquery",
      "label": "jQuery",
      "version": "3.4.1",
      "evidence": "https://shop.example/assets/jquery-3.4.1.min.js"
    }
  ],
  "cveLive": {
    "items": [
      {
        "key": "jquery@3.4.1",
        "technology": "jquery",
        "label": "jQuery",
        "version": "3.4.1",
        "cves": [
          {
            "id": "CVE-2016-10707",
            "score": 7.5,
            "severity": "high",
            "published": "2018-01-18T23:29:00.400",
            "summary": "jQuery 3.0.0-rc.1 is vulnerable to Denial of Service (DoS) due to removing a logic that lowercased attribute names. Any attribute getter using a mixed-cased name for boolean attributes goes into an infinite recursion, exceeding the stack call limit.",
            "references": [
              "https://github.com/jquery/jquery/issues/3133",
              "https://github.com/jquery/jquery/pull/3134",
              "https://snyk.io/vuln/npm:jquery:20160529",
              "https://github.com/jquery/jquery/issues/3133"
            ]
          },
          {
            "id": "CVE-2014-6071",
            "score": 6.1,
            "severity": "medium",
            "published": "2018-01-16T19:29:00.370",
            "summary": "jQuery 1.4.2 allows remote attackers to conduct cross-site scripting (XSS) attacks via vectors related to use of the text method inside after.",
            "references": [
              "http://seclists.org/fulldisclosure/2014/Sep/10",
              "https://bugzilla.redhat.com/show_bug.cgi?id=1136683",
              "https://help.ecostruxureit.com/display/public/UADCE725/Security+fixes+in+StruxureWare+Data+Center+Expert+v7.6.0",
              "http://seclists.org/fulldisclosure/2014/Sep/10"
            ]
          },
          {
            "id": "CVE-2018-18405",
            "score": 6.1,
            "severity": "medium",
            "published": "2020-04-22T18:15:10.990",
            "summary": "jQuery v2.2.2 allows XSS via a crafted onerror attribute of an IMG element. NOTE: this vulnerability has been reported to be spam entry",
            "references": [
              "https://gist.github.com/CyberSecurityUP/26c5b032897630fe8407da4a8ef216d4",
              "https://gitter.im/jquery/jquery?at=5ea844a05cd4fe50a3d7ddc9",
              "https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/VOE7P7APPRQKD4FGNHBKJPDY6FFCOH3W/",
              "https://twitter.com/DanielRufde/status/1255185961866145792"
            ]
          },
          {
            "id": "CVE-2007-2379",
            "score": 5,
            "severity": "medium",
            "published": "2007-04-30T23:19:00.000",
            "summary": "The jQuery framework exchanges data using JavaScript Object Notation (JSON) without an associated protection scheme, which allows remote attackers to obtain the data via a web page that retrieves the data through a URL in the SRC attribute of a SCRIPT element and captures the data using other JavaScript code, aka \"JavaScript Hijacking.\"",
            "references": [
              "http://osvdb.org/43320",
              "http://www.fortifysoftware.com/servlet/downloads/public/JavaScript_Hijacking.pdf",
              "https://security.netapp.com/advisory/ntap-20190416-0007/",
              "http://osvdb.org/43320"
            ]
          },
          {
            "id": "CVE-2011-4969",
            "score": 4.3,
            "severity": "medium",
            "published": "2013-03-08T22:55:01.050",
            "summary": "Cross-site scripting (XSS) vulnerability in jQuery before 1.6.3, when using location.hash to select elements, allows remote attackers to inject arbitrary web script or HTML via a crafted tag.",
            "references": [
              "http://blog.jquery.com/2011/09/01/jquery-1-6-3-released/",
              "http://blog.mindedsecurity.com/2011/07/jquery-is-sink.html",
              "http://bugs.jquery.com/ticket/9521",
              "http://www.openwall.com/lists/oss-security/2013/01/31/3"
            ]
          }
        ],
        "source": "cache",
        "fetchedAt": "2026-12-31T10:28:38.902Z"
      }
    ],
    "vulnerable": [
      {
        "key": "jquery@3.4.1",
        "technology": "jquery",
        "label": "jQuery",
        "version": "3.4.1",
        "cves": [
          {
            "id": "CVE-2016-10707",
            "score": 7.5,
            "severity": "high",
            "published": "2018-01-18T23:29:00.400",
            "summary": "jQuery 3.0.0-rc.1 is vulnerable to Denial of Service (DoS) due to removing a logic that lowercased attribute names. Any attribute getter using a mixed-cased name for boolean attributes goes into an infinite recursion, exceeding the stack call limit.",
            "references": [
              "https://github.com/jquery/jquery/issues/3133",
              "https://github.com/jquery/jquery/pull/3134",
              "https://snyk.io/vuln/npm:jquery:20160529",
              "https://github.com/jquery/jquery/issues/3133"
            ]
          },
          {
            "id": "CVE-2014-6071",
            "score": 6.1,
            "severity": "medium",
            "published": "2018-01-16T19:29:00.370",
            "summary": "jQuery 1.4.2 allows remote attackers to conduct cross-site scripting (XSS) attacks via vectors related to use of the text method inside after.",
            "references": [
              "http://seclists.org/fulldisclosure/2014/Sep/10",
              "https://bugzilla.redhat.com/show_bug.cgi?id=1136683",
              "https://help.ecostruxureit.com/display/public/UADCE725/Security+fixes+in+StruxureWare+Data+Center+Expert+v7.6.0",
              "http://seclists.org/fulldisclosure/2014/Sep/10"
            ]
          },
          {
            "id": "CVE-2018-18405",
            "score": 6.1,
            "severity": "medium",
            "published": "2020-04-22T18:15:10.990",
            "summary": "jQuery v2.2.2 allows XSS via a crafted onerror attribute of an IMG element. NOTE: this vulnerability has been reported to be spam entry",
            "references": [
              "https://gist.github.com/CyberSecurityUP/26c5b032897630fe8407da4a8ef216d4",
              "https://gitter.im/jquery/jquery?at=5ea844a05cd4fe50a3d7ddc9",
              "https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/VOE7P7APPRQKD4FGNHBKJPDY6FFCOH3W/",
              "https://twitter.com/DanielRufde/status/1255185961866145792"
            ]
          },
          {
            "id": "CVE-2007-2379",
            "score": 5,
            "severity": "medium",
            "published": "2007-04-30T23:19:00.000",
            "summary": "The jQuery framework exchanges data using JavaScript Object Notation (JSON) without an associated protection scheme, which allows remote attackers to obtain the data via a web page that retrieves the data through a URL in the SRC attribute of a SCRIPT element and captures the data using other JavaScript code, aka \"JavaScript Hijacking.\"",
            "references": [
              "http://osvdb.org/43320",
              "http://www.fortifysoftware.com/servlet/downloads/public/JavaScript_Hijacking.pdf",
              "https://security.netapp.com/advisory/ntap-20190416-0007/",
              "http://osvdb.org/43320"
            ]
          },
          {
            "id": "CVE-2011-4969",
            "score": 4.3,
            "severity": "medium",
            "published": "2013-03-08T22:55:01.050",
            "summary": "Cross-site scripting (XSS) vulnerability in jQuery before 1.6.3, when using location.hash to select elements, allows remote attackers to inject arbitrary web script or HTML via a crafted tag.",
            "references": [
              "http://blog.jquery.com/2011/09/01/jquery-1-6-3-released/",
              "http://blog.mindedsecurity.com/2011/07/jquery-is-sink.html",
              "http://bugs.jquery.com/ticket/9521",
              "http://www.openwall.com/lists/oss-security/2013/01/31/3"
            ]
          }
        ],
        "source": "cache",
        "fetchedAt": "2026-12-31T10:28:38.902Z"
      }
    ],
    "meta": {
      "source": "cache",
      "cacheDate": "2026-12-31T10:28:38.902Z",
      "stale": false,
      "queries": 0,
      "failed": 0,
      "skipped": 0,
      "checked": 1
    }
  },
  "robots": {
    "fetched": true,
    "error": null,
    "skippedPaths": 0
  }
};
