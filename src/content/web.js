// CORS, information disclosure and subresource findings.

export const webContent = {
  // --------------------------------------------------------------- CORS ----
  'cors.origin-reflected': {
    title: 'CORS بيعكس أي Origin ويرسله ({{origin}})',
    severity: 'high',
    category: 'cors',
    explain:
      'السيرفر خد الـ Origin اللي بعتّه ({Origin: {{origin}}}) وحطه في Access-Control-Allow-Origin زي ما هو. يعني أي موقع في الدنيا يطلب بياناتك، والسيرفر بيوافق عليه.',
    risk: 'أي صفحة يفتحها المستخدم تقدر تقرا ردود موقعك بصلاحيات جلسته. ده تسريب بيانات مباشر لو الرد فيه بيانات المستخدم.',
    fix: {
      app: "اقرا Origin وقارنه بقايمة ثابتة:\nconst allowed = ['https://example.com'];\nif (allowed.includes(req.headers.origin)) {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n  res.setHeader('Vary', 'Origin');\n}",
      nginx: 'add_header Access-Control-Allow-Origin "https://example.com" always;\nadd_header Vary "Origin" always;',
      cloudflare: 'لو الـ CORS من Cloudflare Worker: قارن Origin بقايمة ثابتة، مترجّعش القيمة اللي جاية زي ما هي.'
    },
    verify: 'curl -sI -H "Origin: https://evil.example" https://موقعك | grep -i access-control-allow-origin — لازم يطلع فاضي أو الدومين الصح، مش evil.example.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/CORS']
  },
  'cors.origin-null': {
    title: 'CORS بيقبل Origin: null',
    severity: 'high',
    category: 'cors',
    explain:
      'السيرفر بيرد بـ Access-Control-Allow-Origin: null. القيمة دي بتيجي من صفحات محلية (file://) أو من iframe معزول — يعني من سياق المهاجم.',
    risk: 'صفحة HTML على جهاز المستخدم أو iframe بحرّاسة بيقدر يقرا ردود موقعك.',
    fix: {
      app: "ارفض null صراحةً:\nif (!origin || origin === 'null') return res.status(403).end();\nif (!allowed.includes(origin)) return res.status(403).end();"
    },
    verify: 'curl -sI -H "Origin: null" https://موقعك | grep -i access-control-allow-origin لازم يطلع فاضي.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/CORS']
  },
  'cors.wildcard-credentials': {
    title: 'CORS بيسمح بأي Origin مع credentials',
    severity: 'high',
    category: 'cors',
    explain:
      'الترويسة فيها Access-Control-Allow-Origin: * مع Access-Control-Allow-Credentials: true. المتصفحات الحديثة بترفض الجمع ده، لكن أي وكيل (proxy) أو مكتبة قديمة ممكن تتعامل معاه بشكل مختلف.',
    risk: 'الإعداد ده بيبيّن إن الكود مش بيفلتر Origin أصلاً. لو حد عدّل النجم لدومين، الكوكيز هتتبعت له.',
    fix: {
      app: "لو محتاج credentials، لازم Origin محدد بالاسم:\nres.setHeader('Access-Control-Allow-Origin', 'https://example.com');\nres.setHeader('Access-Control-Allow-Credentials', 'true');\n// ومتستخدمش * مع credentials أبداً"
    },
    verify: 'curl -sI -H "Origin: https://evil.example" https://موقعك | grep -i "access-control-allow-" — لازم يطلع Origin محدد، مش *.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/CORS']
  },
  'cors.wildcard': {
    title: 'CORS مفتوح للجميع (Access-Control-Allow-Origin: *)',
    severity: 'low',
    category: 'cors',
    explain:
      'الرد بيسمح لأي موقع يقراه. ده طبيعي لو الرد بيانات عامة (أسعار، مقالات، حالة خدمة)، ومش طبيعي لو فيه بيانات مستخدم.',
    risk: 'لو الرد فيه أي بيانات خاصة، أي موقع يقدر يقراها. ولو الرد عام، مفيش خطر — بس راجع إيه اللي بيرجّعه المسار ده.',
    fix: {
      app: 'لو الرد بيانات عامة، سيبها *. ولو فيه أي بيانات مستخدم، حدد الدومينات المسموحة بالاسم.',
      nginx: 'add_header Access-Control-Allow-Origin "*" always;  # للمحتوى العام فقط'
    },
    verify: 'افتح المسار ده في المتصفح من غير تسجيل دخول، وشوف الرد: لو فيه أي بيانات شخصية، امنعه.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/CORS']
  },

  // ----------------------------------------------------- info disclosure ---
  'info.server-version': {
    title: 'إصدار السيرفر ظاهر ({{value}})',
    severity: 'low',
    category: 'info',
    explain: 'ترويسة Server بتعلن اسم السيرفر وإصداره. ده مش ثغرة، لكنه بيوفر على المهاجم أول خطوة: البحث عن ثغرات الإصدار ده.',
    risk: 'لو الإصدار فيه ثغرة معروفة، المهاجم مش محتاج يخمّن. بيجيب الاستغلال على طول.',
    fix: {
      nginx: 'server_tokens off;  # ولو بتستخدم أسماء في more_set_headers: server_tokens build;',
      apache: 'ServerTokens Prod\nServerSignature Off',
      cloudflare: 'مش هتقدر تخفي إصدار السيرفر الأصلي بالكامل، لكن Cloudflare بترجّع اسم السيرفر بتاعها في معظم الحالات.'
    },
    verify: 'curl -sI https://موقعك | grep -i "^server:" لازم يطلع اسم بدون رقم إصدار.',
    references: ['https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens']
  },
  'info.powered-by': {
    title: 'ترويسة X-Powered-By ظاهرة ({{value}})',
    severity: 'low',
    category: 'info',
    explain: 'الترويسة دي بتعلن التقنية اللي شغالة (PHP أو Express أو ASP.NET). مش لازم حد يعرفها.',
    risk: 'بتضيّق خيارات المهاجم: بيعرف يجرّب إيه من غير تخمين.',
    fix: {
      nginx: 'proxy_hide_header X-Powered-By;\nadd_header X-Powered-By "" always;  # لو الترويسة بتيجي من التطبيق',
      apache: 'Header unset X-Powered-By',
      app: "Express: app.disable('x-powered-by');\nPHP: expose_php = Off في php.ini",
      vercel: 'في next.config.js: poweredByHeader: false'
    },
    verify: 'curl -sI https://موقعك | grep -i x-powered-by لازم يطلع فاضي.',
    references: ['https://owasp.org/www-project-secure-headers/']
  },
  'info.framework-version': {
    title: 'إصدار إطار العمل ظاهر ({{value}})',
    severity: 'low',
    category: 'info',
    explain: 'ترويسة زي X-AspNet-Version بتعلن إصدار إطار العمل بالرقم.',
    risk: 'نفس مشكلة إصدار السيرفر: بحث أسرع عن ثغرة مطابقة.',
    fix: {
      nginx: 'proxy_hide_header X-AspNet-Version;\nproxy_hide_header X-AspNetMvc-Version;',
      apache: 'Header unset X-AspNet-Version\nHeader unset X-AspNetMvc-Version',
      app: 'في web.config: <httpRuntime enableVersionHeader="false" />'
    },
    verify: 'curl -sI https://موقعك | grep -i aspnet لازم يطلع فاضي.',
    references: ['https://learn.microsoft.com/en-us/dotnet/api/system.web.configuration.httpruntimesection']
  },
  'info.meta-generator': {
    title: 'وسم generator في HTML بيعلن التقنية ({{value}})',
    severity: 'info',
    category: 'info',
    explain: 'الصفحة فيها <meta name="generator"> بيقول التقنية والإصدار اللي بنت الصفحة.',
    risk: 'بيوفر معلومة مجانية عن المنصة المستخدمة، وممكن يحدد إصدار فيه ثغرة معروفة.',
    fix: {
      app: 'امسح وسم <meta name="generator"> من القالب. في WordPress: remove_action(\'wp_head\', \'wp_generator\');',
      cloudflare: 'Transform Rule على HTML صعب. الأفضل تعديل القالب.'
    },
    verify: 'اعرض مصدر الصفحة (Ctrl+U) وابحث عن generator: لازم مفيش نتيجة.',
    references: ['https://owasp.org/www-project-top-ten/']
  },
  'info.verbose-error': {
    title: 'رسالة خطأ مفصلة بترجّع تفاصيل داخلية',
    severity: 'medium',
    category: 'info',
    explain:
      'رد الخطأ بيرجّع نص من السيرفر أو قاعدة البيانات (زي {{sample}}). الرسالة دي مكتوبة للمطور، مش للزائر.',
    risk: 'بتكشف مسارات الملفات، أسماء الجداول، ونوع قاعدة البيانات. ده وقود لأي محاولة استغلال تالية.',
    fix: {
      nginx: 'error_page 500 502 503 504 /50x.html;\n# ولو التطبيق بيرجّع الأخطاء بنفسه:\nproxy_intercept_errors on;',
      apache: 'ErrorDocument 500 /50x.html\nphp_flag display_errors off',
      app: 'PHP: display_errors=Off و log_errors=On في الإنتاج. Express: app.use((err, req, res, next) => { console.error(err); res.status(500).send("حدث خطأ"); });'
    },
    verify: 'اطلب مسار مش موجود ومسار بيكسر التطبيق: الرد لازم صفحة عامة، والتفاصيل في السجلات بس.',
    references: ['https://owasp.org/www-community/Improper_Error_Handling']
  },

  // ------------------------------------------------------------- assets ----
  'assets.mixed-content': {
    title: 'محتوى مختلط: {{count}} مورد بـ http داخل صفحة https',
    severity: 'medium',
    category: 'assets',
    explain:
      'الصفحة شغالة على HTTPS لكن بتحمّل موارد (سكربت أو صورة أو إطار) من http://. المتصفح بيمنع السكربتات دي وبيحذّر على الصور.',
    risk: 'الموارد دي قابلة للاعتراض والتعديل. سكربت متحمّل على HTTP بيقدر يقرا كل الصفحة ويكتب فيها.',
    fix: {
      app: 'بدّل كل http:// بـ https:// في القوالب، وأضف upgrade-insecure-requests في CSP كشبكة أمان.',
      nginx: nginxHeaderInline(),
      cloudflare: 'SSL/TLS ثم Edge Certificates ثم Automatic HTTPS Rewrites: فعّلها.'
    },
    verify: 'F12 ثم Console: مفيش تحذير Mixed Content. وفي Network، كل الموارد https.',
    references: ['https://developer.mozilla.org/docs/Web/Security/Mixed_content']
  },
  'assets.form.insecure': {
    title: 'نموذج (form) بيرسل على http://',
    severity: 'high',
    category: 'assets',
    explain: 'فيه <form> في الصفحة بيرسل البيانات (action) على http://. يعني أي بيانات يدخلها المستخدم بتمشي مكشوفة.',
    risk: 'كلمات المرور وبيانات الدفع بتتبعت نص صريح على الشبكة. ده أخطر من صورة مختلطة بكتير.',
    fix: {
      app: 'بدّل action في النموذج لـ https:// أو لمسار نسبي (من غير دومين) عشان ياخد بروتوكول الصفحة.',
      nginx: nginxHeaderInline()
    },
    verify: 'اعرض مصدر الصفحة وابحث عن action="http: — لازم مفيش نتيجة.',
    references: ['https://developer.mozilla.org/docs/Web/HTML/Element/form']
  },
  'assets.sri.missing': {
    title: 'سكربتات خارجية بدون Subresource Integrity ({{count}})',
    severity: 'low',
    category: 'assets',
    explain:
      'فيه {{count}} سكربت متحمّل من دومين خارجي بدون خاصية integrity. يعني لو الـ CDN اتخترق أو الملف اتغيّر، المتصفح هيشغّل النسخة الجديدة فوراً.',
    risk: 'اختراق مكتبة أو CDN بيحوّل كل المواقع اللي بتستخدمه لمواقع ضارة في نفس اللحظة.',
    fix: {
      app: 'أضف integrity و crossorigin لكل سكربت خارجي:\n<script src="https://cdn.example.com/lib.js" integrity="sha384-..." crossorigin="anonymous"></script>\nاحسب الـ hash من الملف نفسه: openssl dgst -sha384 -binary lib.js | openssl base64 -A',
      nginx: 'لو بتقدم الملفات من سيرفرك، مفيش حاجة تعملها هنا: الأفضل تستضيف المكتبة بنفسك بدل CDN.'
    },
    verify: 'F12 ثم Network: كل سكربت خارجي عنده integrity. وفي Console مفيش رسالة Failed to find a valid digest.',
    references: ['https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity']
  }
};

/** @returns {string} */
function nginxHeaderInline() {
  return 'add_header Content-Security-Policy "upgrade-insecure-requests" always;';
}
