// Security header findings: what each one means, why it matters, the exact fix
// for every stack Mirsad supports, and how the owner proves the fix worked.

const HSTS_VALUE = 'max-age=31536000; includeSubDomains; preload';

/** @param {string} name @param {string} value */
const nginxHeader = (name, value) => 'add_header ' + name + ' "' + value + '" always;';

/** @param {string} name @param {string} value */
const apacheHeader = (name, value) => 'Header always set ' + name + ' "' + value + '"';

/** @param {string} name @param {string} value */
const netlifyHeader = (name, value) => '  ' + name + ': ' + value;

/** @param {string} name @param {string} value */
const vercelHeader = (name, value) =>
  '{\n  "headers": [\n    {\n      "source": "/(.*)",\n      "headers": [{ "key": "' +
  name +
  '", "value": "' +
  value +
  '" }]\n    }\n  ]\n}';

export const headersContent = {
  // ---------------------------------------------------------------- CSP ----
  'headers.csp.missing': {
    title: 'لا توجد سياسة أمان للمحتوى (CSP)',
    severity: 'high',
    category: 'headers',
    explain:
      'سياسة CSP هي الترويسة اللي بتحدد للمتصفح منين مسموح له يحمّل سكربتات وصور وإطارات. من غيرها، المتصفح بيحمّل أي سكربت يلاقيه في الصفحة، حتى لو المهاجم قدر يحقن سطر واحد فيها.',
    risk: 'أي ثغرة XSS في الموقع بتبقى قابلة للتنفيذ على طول: سكربت المهاجم بيشتغل بصلاحيات الصفحة، ويقدر يقرا الكوكيز ويرسلها له أو يعمل أي حاجة باسم المستخدم.',
    fix: {
      nginx: nginxHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests"
      ),
      apache: apacheHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests"
      ),
      vercel: vercelHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests"
      ),
      netlify: netlifyHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests"
      ),
      cloudflare:
        'Rules ثم Transform Rules ثم Modify Response Header: نوع Modify، اسم الترويسة Content-Security-Policy، والقيمة نفس السياسة اللي فوق. لو بتستخدم Cloudflare Pages اكتب السياسة في ملف _headers في جذر المشروع.',
      app: "لو الصفحة فيها سكربت أو ستايل مكتوب جوه HTML، ابدأ بالسياسة في وضع المراقبة فقط: Content-Security-Policy-Report-Only مع report-uri، وشوف التقارير أسبوع، وبعدين شدّدها."
    },
    verify:
      'افتح الموقع، F12 ثم Network، اضغط على أول طلب: لازم تلاقي Content-Security-Policy في Response Headers. وفي Console مفيش رسائل Refused to execute.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/CSP']
  },
  'headers.csp.report-only': {
    title: 'سياسة CSP موجودة لكن في وضع المراقبة فقط',
    severity: 'medium',
    category: 'headers',
    explain:
      'الترويسة Content-Security-Policy-Report-Only بتسجل المخالفات ومش بتمنعها. مفيدة كخطوة أولى، لكن لو سبتها كده على طول، مفيش حماية فعلية.',
    risk: 'المتصفح بيقولك "كان ممكن يحصل كذا" وبيسمح بيه في نفس الوقت. الحماية على الورق بس.',
    fix: {
      nginx:
        'خد نفس قيمة الترويسة Report-Only وحطها في Content-Security-Policy بدل منها:\n' + nginxHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      apache: apacheHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      vercel: vercelHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      netlify: netlifyHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      cloudflare: 'بدّل اسم الترويسة في Transform Rule من Content-Security-Policy-Report-Only إلى Content-Security-Policy.'
    },
    verify: 'بعد النشر، F12 ثم Console: مفيش سكربت من الموقع نفسه اتمنع، والترويسة Report-Only اختفت من Response Headers.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/CSP']
  },
  'headers.csp.meta-only': {
    title: 'سياسة CSP مكتوبة في وسم meta، مش في ترويسة',
    severity: 'medium',
    category: 'headers',
    explain:
      'الصفحة فيها سياسة أمان للمحتوى، بس جوّه HTML في وسم <meta http-equiv="Content-Security-Policy"> مش في ترويسة الرد. المتصفح بيلتزم بيها فعلاً، فمش صح نقول "مفيش سياسة". بس الوسم ده مش بيعمل كل حاجة: مفيش فيه frame-ancestors (المتصفح بيتجاهلها جوه meta، فالحماية من التضمين في إطار مش موجودة)، ولا report-uri ولا sandbox، وبيمشي على مستند HTML ده بس — مش على ملفات الجافاسكريبت ولا ردود JSON ولا الصور، وأي حاجة اتحمّلت قبل ما المتصفح يوصل للوسم مش متغطية.',
    risk: 'الصفحة محمية من سكربت خارجي زي ما السياسة بتقول، لكنها مش محمية من التضمين في إطار موقع تاني (clickjacking)، ومفيش تقارير مخالفات توصلك، وملفات الجافاسكريبت نفسها بتتقدم من غير أي سياسة.',
    fix: {
      nginx:
        'انقل نفس السياسة اللي في الوسم لترويسة الرد، وخدها من الصفحة زي ما هي (مش من المثال):\n' +
        nginxHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
      apache: apacheHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
      vercel: vercelHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
      netlify: netlifyHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
      cloudflare:
        'Rules ثم Transform Rules ثم Modify Response Header: اسم الترويسة Content-Security-Policy، والقيمة نفس سياسة الوسم. سيب الوسم مكانه كخط تاني للاحتياط، بس الترويسة هي اللي بتحمي فعلاً.',
      app:
        'لو الاستضافة بتاعتك مش بتسمح بترويسات (استضافة ثابتة مجانية مثلاً)، الوسم هو أقصى حاجة تقدر تعملها. ساعتها ضيف X-Frame-Options: DENY من إعدادات الاستضافة لو متاحة، لأنها البديل الوحيد لحماية التضمين.'
    },
    verify:
      'من الطرفية: curl -sI https://موقعك | grep -i content-security-policy — لازم يرجع سطر الترويسة. وبعدها F12 ثم Network ثم أول طلب، وشوف Response Headers. لو الترويسة ظهرت، الوسم مش محتاج تتشال، بس الترويسة هي اللي بتغطي كل الردود.',
    references: [
      'https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy',
      'https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors'
    ]
  },
  'headers.csp.no-script-directive': {
    title: 'السياسة بدون script-src أو default-src',
    severity: 'medium',
    category: 'headers',
    explain:
      'سياسة CSP من غير script-src أو default-src مش بتحدد مصدر السكربتات خالص، يعني الجزء اللي بيحمي من XSS مش موجود فيها.',
    risk: 'السياسة موجودة وشكلها مطمن، لكنها مش بتمنع سكربت من مصدر خارجي.',
    fix: {
      nginx: nginxHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      apache: apacheHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      vercel: vercelHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      netlify: netlifyHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    },
    verify: 'في Response Headers لازم تلاقي script-src أو default-src جوه قيمة CSP.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/script-src']
  },
  'headers.csp.unsafe-inline': {
    title: "CSP بتسمح بـ 'unsafe-inline'",
    severity: 'high',
    category: 'headers',
    explain:
      "'unsafe-inline' معناها: أي سكربت مكتوب جوه الصفحة نفسها مسموح. ده بيلغي أهم فايدة في CSP، لأن الحقن بيدخل سكربت جوه الصفحة.",
    risk: 'لو فيه أي نقطة XSS، السياسة مش هتوقفها. الهجوم بيكتب سطر script جوه الصفحة والسكربت بيشتغل عادي.',
    fix: {
      app: "شيل 'unsafe-inline' من script-src، وبدلها استخدم nonce متغير مع كل رد:\nscript-src 'nonce-{{random}}' 'strict-dynamic'\nوفي القالب: <script nonce=\"{{random}}\">. الـ nonce لازم يتولد على السيرفر لكل طلب وميتكررش.",
      nginx: nginxHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      cloudflare: 'لو بتستخدم Cloudflare Workers تقدر تضيف nonce لكل رد من غير ما تعدّل السيرفر، وتشيل unsafe-inline من السياسة.'
    },
    verify: 'بعد التغيير، F12 ثم Console: مفيش رسالة Refused to execute inline script، والصفحة شغالة عادي. لو ظهرت، يبقى فيه سكربت جوه HTML محتاج nonce.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/script-src']
  },
  'headers.csp.unsafe-eval': {
    title: "CSP بتسمح بـ 'unsafe-eval'",
    severity: 'medium',
    category: 'headers',
    explain:
      "'unsafe-eval' بتسمح للكود إنه يشغّل كود نصي وقت التشغيل (eval و new Function). ده بيفتح باب لتنفيذ نص جاي من المستخدم أو من رد سيرفر.",
    risk: 'أي مدخل بيوصل لـ eval بيبقى تنفيذ كود. كمان مكتبات قديمة بتستغلها من غير ما تكون عارف.',
    fix: {
      app: "شيل 'unsafe-eval' من script-src، وصلّح الكود اللي محتاجها: JSON.parse بدل eval، ومكتبة حديثة بدل اللي بتعمل compile للقوالب وقت التشغيل.",
      nginx: nginxHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    },
    verify: 'في Console مفيش رسالة EvalError أو Refused to evaluate. جرّب الصفحة اللي فيها أكثر تفاعل، لأن المشكلة بتظهر هناك بس.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/script-src']
  },
  'headers.csp.wildcard': {
    title: 'CSP فيها نجم (*) في مصدر السكربتات',
    severity: 'high',
    category: 'headers',
    explain:
      'النجم في script-src معناه: أي دومين في الدنيا مسموح يحمّل سكربت في صفحتك. ده بيحوّل السياسة لشكل بدون معنى.',
    risk: 'المهاجم يقدر يستضيف سكربت على دومين مجاني ويحقنه، والمتصفح هيقبله لأنه مطابق للسياسة.',
    fix: {
      nginx: nginxHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      apache: apacheHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      vercel: vercelHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      netlify: netlifyHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      app: 'اكتب الدومينات اللي بتستخدمها بالفعل بس، واحد واحد. لو محتاج دومين كتير، ابدأ من Report-Only وشوف التقارير.'
    },
    verify: 'افتح الصفحة وتأكد إن كل السكربتات اتحملت (Network كله 200) وإن مفيش دومين خارجي في CSP غير اللي انت محتاجه.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/script-src']
  },
  'headers.csp.data-script': {
    title: 'CSP بتسمح بسكربتات من data: أو blob:',
    severity: 'medium',
    category: 'headers',
    explain: 'data: و blob: بيخلوا الصفحة تشغّل سكربت جاي كنص مدمج، وده أسهل طريقة يلف بيها المهاجم على فلتر.',
    risk: 'الحقن بيبقى ممكن من غير دومين خارجي، وأدوات الحماية اللي بتفلتر الدومينات مش هتشوفه.',
    fix: {
      nginx: nginxHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      app: 'شيل data: و blob: من script-src. لو محتاجهم لملفات ميديا، حطهم في img-src أو media-src بس.'
    },
    verify: 'في Console مفيش Refused to load. لو ظهر بعد التغيير، يبقى فيه مكتبة بتعمل سكربت من blob ومحتاجة worker-src بدل script-src.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy']
  },
  'headers.csp.no-object-src': {
    title: "CSP من غير object-src 'none'",
    severity: 'low',
    category: 'headers',
    explain: 'object-src بتتحكم في وسوم <object> و <embed>. لو مش محددة ومفيش default-src، المتصفح بيسمح بتحميل محتوى خارجي جواها.',
    risk: 'ملفات Flash/PDF/Java قديمة بتتحمّل من مصادر خارجية، وبتفتح مسارات تنفيذ قديمة في المتصفح.',
    fix: {
      nginx: nginxHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      apache: apacheHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      vercel: vercelHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      netlify: netlifyHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    },
    verify: 'زود object-src none في السياسة وتأكد إن مفيش <object> أو <embed> في الموقع اتكسر.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/object-src']
  },
  'headers.csp.no-base-uri': {
    title: 'CSP من غير base-uri',
    severity: 'low',
    category: 'headers',
    explain:
      'base-uri بتمنع المهاجم من إنه يحط وسم <base href> في الصفحة، والوسم ده بيغيّر معنى كل الروابط النسبية في الصفحة.',
    risk: 'لو المهاجم قدر يحقن <base>، كل الروابط النسبية بتتحول لموقعه، بما فيها روابط السكربتات وملفات تسجيل الدخول.',
    fix: {
      nginx: nginxHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      apache: apacheHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      vercel: vercelHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
      netlify: netlifyHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    },
    verify: 'أضف base-uri self، واتأكد إن الصفحات اللي فيها <base> مقصود إنها شغالة زي ما هي.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/base-uri']
  },
  'headers.csp.no-frame-ancestors': {
    title: 'CSP من غير frame-ancestors',
    severity: 'medium',
    category: 'headers',
    explain:
      'frame-ancestors هي اللي بتقول مين مسموح له يحط موقعك جوه إطار. من غيرها الحماية الوحيدة هي X-Frame-Options القديمة، ولو هي كمان مش موجودة يبقى الموقع قابل للتضمين.',
    risk: 'clickjacking: حد يحط موقعك في إطار شفاف فوق زرار، والمستخدم يفتكر إنه بيدوس في مكان تاني وهو بيدوس على موقعك.',
    fix: {
      nginx: nginxHeader('Content-Security-Policy', "frame-ancestors 'none'"),
      apache: apacheHeader('Content-Security-Policy', "frame-ancestors 'none'"),
      vercel: vercelHeader('Content-Security-Policy', "frame-ancestors 'none'"),
      netlify: netlifyHeader('Content-Security-Policy', "frame-ancestors 'none'"),
      cloudflare: 'Transform Rule: أضف frame-ancestors none لنفس ترويسة CSP الموجودة، متضيفش ترويسة CSP تانية لأن المتصفح بيطبّق الاتنين مع بعض.'
    },
    verify: 'افتح صفحة اختبار iframe على دومين تاني وحاول تحط موقعك جواها: لازم تطلع شاشة رفض، مش الصفحة.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors']
  },
  'headers.csp.no-upgrade-insecure': {
    title: 'CSP من غير upgrade-insecure-requests',
    severity: 'info',
    category: 'headers',
    explain:
      'upgrade-insecure-requests بتخلي المتصفح يحوّل أي طلب http:// جوه الصفحة لـ https:// لوحده. سطر واحد بيقلل مشاكل المحتوى المختلط.',
    risk: 'من غيرها، أي صورة أو سكربت قديم بـ http بيفضل مكشوف أو بيتمنع، حسب نوعه.',
    fix: {
      nginx: nginxHeader('Content-Security-Policy', "upgrade-insecure-requests"),
      netlify: netlifyHeader('Content-Security-Policy', "upgrade-insecure-requests"),
      app: 'أضف upgrade-insecure-requests في آخر سياسة CSP الموجودة عندك، مش كترويسة جديدة.'
    },
    verify: 'افتح الصفحة واتأكد إن الصور والسكربتات القديمة بـ http اتحولت لـ https في تبويب Network.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/upgrade-insecure-requests']
  },

  // --------------------------------------------------------------- HSTS ----
  'headers.hsts.missing': {
    title: 'الترويسة HSTS غير موجودة',
    severity: 'medium',
    category: 'headers',
    explain:
      'HSTS بتقول للمتصفح: الموقع ده متكلموش غير على HTTPS لمدة انت بتحددها. من غيرها، أول زيارة بتبدأ على HTTP لو المستخدم كتب العنوان من غير https.',
    risk: 'على شبكة واي فاي عامة، حد يقدر يعترض أول طلب ويعمل SSL stripping: يشيل التحويل لـ HTTPS ويقرا كل حاجة.',
    fix: {
      nginx: nginxHeader('Strict-Transport-Security', HSTS_VALUE),
      apache: apacheHeader('Strict-Transport-Security', HSTS_VALUE),
      vercel: vercelHeader('Strict-Transport-Security', HSTS_VALUE),
      netlify: netlifyHeader('Strict-Transport-Security', HSTS_VALUE),
      cloudflare: 'SSL/TLS ثم Edge Certificates ثم HSTS: فعّلها، max-age سنة، Include subdomains، Preload. Cloudflare بتضيفها لكل الردود.'
    },
    verify:
      'شغّل curl -sI https://موقعك | grep -i strict واتأكد إن max-age ظاهر. أو افتح الموقع في المتصفح واتأكد إن العنوان بقى https لوحده.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security']
  },
  'headers.hsts.disabled': {
    title: 'HSTS متعطلة (max-age=0)',
    severity: 'medium',
    category: 'headers',
    explain: 'max-age=0 معناها للمتصفح: امسح أي HSTS محفوظة عندك للموقع ده. ده بيستخدم عادة في التطوير وبيتنسى في الإنتاج.',
    risk: 'كل الحماية اللي المتصفح كان بيوفرها اتمسحت، والزيارة الجاية بتبدأ من HTTP تاني.',
    fix: {
      nginx: nginxHeader('Strict-Transport-Security', HSTS_VALUE),
      apache: apacheHeader('Strict-Transport-Security', HSTS_VALUE),
      netlify: netlifyHeader('Strict-Transport-Security', HSTS_VALUE)
    },
    verify: 'curl -sI https://موقعك | grep -i strict لازم يطلع max-age=31536000 مش صفر.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security']
  },
  'headers.hsts.max-age-short': {
    title: 'مدة HSTS قصيرة ({{days}} يوم)',
    severity: 'low',
    category: 'headers',
    explain:
      'max-age الحالي {{maxAge}} ثانية، يعني {{days}} يوم بس من الحماية. الموصى به سنة كاملة (31536000 ثانية).',
    risk: 'لو المدة قصيرة، المتصفح بينسى الطلب بسرعة والثغرة بترجع مفتوحة كل شوية.',
    fix: {
      nginx: nginxHeader('Strict-Transport-Security', HSTS_VALUE),
      apache: apacheHeader('Strict-Transport-Security', HSTS_VALUE),
      vercel: vercelHeader('Strict-Transport-Security', HSTS_VALUE),
      netlify: netlifyHeader('Strict-Transport-Security', HSTS_VALUE)
    },
    verify: 'curl -sI https://موقعك | grep -i strict والرقم لازم يبقى 31536000.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security']
  },
  'headers.hsts.no-subdomains': {
    title: 'HSTS بدون includeSubDomains',
    severity: 'low',
    category: 'headers',
    explain: 'من غير includeSubDomains، الحماية على النطاق الرئيسي بس. أي نطاق فرعي (زي blog.موقعك) بيفضل يقدر يشتغل على HTTP.',
    risk: 'النطاقات الفرعية القديمة أو المنسية بتبقى باب خلفي على نفس الكوكيز.',
    fix: {
      nginx: nginxHeader('Strict-Transport-Security', HSTS_VALUE),
      apache: apacheHeader('Strict-Transport-Security', HSTS_VALUE),
      netlify: netlifyHeader('Strict-Transport-Security', HSTS_VALUE)
    },
    verify: 'اتأكد إن كل النطاقات الفرعية بتشتغل على HTTPS الأول، وبعدها ضيف includeSubDomains.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security']
  },
  'headers.hsts.no-preload': {
    title: 'HSTS بدون preload',
    severity: 'info',
    category: 'headers',
    explain:
      'preload بتخلي المتصفحات تعرف إن الموقع HTTPS قبل أول زيارة أصلاً. محتاجة تسجيل في hstspreload.org بعد ما الترويسة تكون مستقرة.',
    risk: 'أول زيارة لسه مكشوفة. الخطر صغير لكنه موجود، وخصوصاً للزوار الجدد.',
    fix: {
      nginx: nginxHeader('Strict-Transport-Security', HSTS_VALUE),
      apache: apacheHeader('Strict-Transport-Security', HSTS_VALUE),
      netlify: netlifyHeader('Strict-Transport-Security', HSTS_VALUE),
      app: 'ضيف preload للترويسة، استنى كام شهر، وبعدها سجّل النطاق في hstspreload.org. التسجيل صعب الرجوع فيه، فمتستعجلش.'
    },
    verify: 'curl -sI https://موقعك | grep -i strict لازم يحتوي preload.',
    references: ['https://hstspreload.org/']
  },

  // ------------------------------------------------------------- framing ---
  'headers.frame.missing': {
    title: 'لا توجد حماية من التضمين في إطار (clickjacking)',
    severity: 'medium',
    category: 'headers',
    explain:
      'مفيش X-Frame-Options ولا frame-ancestors، يعني أي موقع يقدر يحط موقعك جوه iframe ويغطيه بأي حاجة.',
    risk: 'clickjacking: صفحة شفافة فوق موقعك، والمستخدم بيدوس على "اشترك" أو "احذف" وهو فاكر إنه بيدوس في مكان تاني.',
    fix: {
      nginx: nginxHeader('X-Frame-Options', 'DENY') + '\n' + nginxHeader('Content-Security-Policy', "frame-ancestors 'none'"),
      apache: apacheHeader('X-Frame-Options', 'DENY') + '\n' + apacheHeader('Content-Security-Policy', "frame-ancestors 'none'"),
      vercel: vercelHeader('X-Frame-Options', 'DENY'),
      netlify: netlifyHeader('X-Frame-Options', 'DENY'),
      cloudflare: 'Transform Rule: X-Frame-Options بقيمة DENY. ولو عندك CSP، ضيف frame-ancestors none جواها.'
    },
    verify: 'جرّب تحط موقعك في iframe من صفحة تانية: لازم المتصفح يرفض. وفي Response Headers لازم تلاقي x-frame-options.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options']
  },
  'headers.xfo.invalid': {
    title: 'X-Frame-Options بقيمة غير صحيحة',
    severity: 'low',
    category: 'headers',
    explain: 'القيمة الظاهرة مش من القيمتين المعتمدتين (DENY أو SAMEORIGIN). ALLOW-FROM مثلاً متوقفة ومش مدعومة في المتصفحات الحديثة.',
    risk: 'الترويسة موجودة وشكلها مطمن لكن المتصفح بيتجاهلها، فالحماية صفر.',
    fix: {
      nginx: nginxHeader('X-Frame-Options', 'SAMEORIGIN'),
      apache: apacheHeader('X-Frame-Options', 'SAMEORIGIN'),
      netlify: netlifyHeader('X-Frame-Options', 'SAMEORIGIN'),
      app: 'لو محتاج تسمح لدومين معين يحط الموقع في إطار، استخدم CSP frame-ancestors مع الدومين ده، وX-Frame-Options سيبها SAMEORIGIN.'
    },
    verify: 'curl -sI https://موقعك | grep -i x-frame لازم يطلع DENY أو SAMEORIGIN.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options']
  },

  // ------------------------------------------------------ the small ones ---
  'headers.nosniff.missing': {
    title: 'X-Content-Type-Options غير موجودة',
    severity: 'low',
    category: 'headers',
    explain:
      'من غير nosniff، المتصفح ممكن يخمّن نوع الملف بنفسه. ملف نصي بيرفعه مستخدم ممكن المتصفح يعتبره سكربت ويشغّله.',
    risk: 'ملف مرفوع (صورة أو نص) بيتنفذ كسكربت في سياق موقعك، وده نوع XSS مش محتاج حقن في الصفحة.',
    fix: {
      nginx: nginxHeader('X-Content-Type-Options', 'nosniff'),
      apache: apacheHeader('X-Content-Type-Options', 'nosniff'),
      vercel: vercelHeader('X-Content-Type-Options', 'nosniff'),
      netlify: netlifyHeader('X-Content-Type-Options', 'nosniff'),
      cloudflare: 'Transform Rule: X-Content-Type-Options بقيمة nosniff.'
    },
    verify: 'curl -sI https://موقعك | grep -i x-content-type لازم يطلع nosniff.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options']
  },
  'headers.referrer.missing': {
    title: 'Referrer-Policy غير موجودة',
    severity: 'low',
    category: 'headers',
    explain:
      'من غير Referrer-Policy، المتصفح بيبعت عنوان الصفحة كاملة مع كل طلب خارجي. العنوان ممكن يحتوي معرّفات أو توكنات أو مسار داخلي.',
    risk: 'تسريب معلومات: روابط داخلية، أسماء صفحات، وأحياناً توكن في الـ query بيوصل لمواقع تانية من غير ما تعرف.',
    fix: {
      nginx: nginxHeader('Referrer-Policy', 'strict-origin-when-cross-origin'),
      apache: apacheHeader('Referrer-Policy', 'strict-origin-when-cross-origin'),
      vercel: vercelHeader('Referrer-Policy', 'strict-origin-when-cross-origin'),
      netlify: netlifyHeader('Referrer-Policy', 'strict-origin-when-cross-origin'),
      cloudflare: 'Transform Rule: Referrer-Policy بقيمة strict-origin-when-cross-origin.'
    },
    verify: 'افتح أي رابط خارجي من موقعك، وفي تبويب Network عند الطلب الخارجي اتأكد إن Referer فيه الدومين بس مش المسار الكامل.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy']
  },
  'headers.referrer.unsafe': {
    title: 'Referrer-Policy بتسرّب العنوان الكامل',
    severity: 'low',
    category: 'headers',
    explain: 'القيمة الحالية (unsafe-url أو no-referrer-when-downgrade) بتبعت العنوان الكامل للمواقع الخارجية على HTTPS.',
    risk: 'أي معرّف أو توكن في رابط داخلي بيتسرب لطرف تالت.',
    fix: {
      nginx: nginxHeader('Referrer-Policy', 'strict-origin-when-cross-origin'),
      apache: apacheHeader('Referrer-Policy', 'strict-origin-when-cross-origin'),
      netlify: netlifyHeader('Referrer-Policy', 'strict-origin-when-cross-origin')
    },
    verify: 'curl -sI https://موقعك | grep -i referrer-policy لازم يطلع strict-origin-when-cross-origin.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy']
  },
  'headers.permissions-policy.missing': {
    title: 'Permissions-Policy غير موجودة',
    severity: 'info',
    category: 'headers',
    explain:
      'Permissions-Policy بتقفل مميزات المتصفح اللي مش محتاجها: الكاميرا، الميكروفون، الموقع، الحساسات. من غيرها أي سكربت في الصفحة يقدر يطلبها.',
    risk: 'سكربت خارجي أو إعلان يقدر يطلب صلاحيات من المستخدم باسم موقعك.',
    fix: {
      nginx: nginxHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()'),
      apache: apacheHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()'),
      vercel: vercelHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()'),
      netlify: netlifyHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()')
    },
    verify: 'curl -sI https://موقعك | grep -i permissions-policy، واتأكد إن المميزات اللي الموقع محتاجها فعلاً مش مقفولة.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy']
  },
  'headers.https.redirect-missing': {
    title: 'HTTP مش بيحوّل لـ HTTPS',
    severity: 'high',
    category: 'headers',
    explain:
      'الطلب على http:// ماردّش بتحويل دائم لـ https://. ده معناه إن الموقع بيفضل يشتغل على اتصال مكشوف، أو بيقطع الطلب.',
    risk: 'كل زيارة بتبدأ على HTTP مكشوفة للاعتراض. أي كوكي بتبعت على HTTP بتقرا بالكامل.',
    fix: {
      nginx: 'server {\n  listen 80;\n  server_name example.com;\n  return 301 https://$host$request_uri;\n}',
      apache: '<VirtualHost *:80>\n  ServerName example.com\n  Redirect permanent / https://example.com/\n</VirtualHost>',
      vercel: '{\n  "redirects": [\n    { "source": "/(.*)", "has": [{ "type": "header", "key": "x-forwarded-proto", "value": "http" }], "destination": "https://example.com/$1", "permanent": true }\n  ]\n}',
      netlify: '[[redirects]]\n  from = "http://example.com/*"\n  to = "https://example.com/:splat"\n  status = 301\n  force = true',
      cloudflare: 'SSL/TLS ثم Edge Certificates ثم Always Use HTTPS: فعّلها. أسرع طريقة وتحويل 301 تلقائي.'
    },
    verify: 'curl -sI http://موقعك | head -3 لازم يطلع 301 أو 308 مع Location يبدأ بـ https.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Redirections']
  }
};
