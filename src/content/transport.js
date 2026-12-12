// Transport findings: TLS and cookies.

export const transportContent = {
  // ---------------------------------------------------------------- TLS ----
  'tls.https.unavailable': {
    title: 'تعذر إنشاء اتصال HTTPS',
    severity: 'critical',
    category: 'tls',
    explain: 'المحاولة على المنفذ 443 فشلت. إما مفيش شهادة، أو السيرفر مش شغال على 443، أو فيه سيرفر في النص بيرفض الاتصال.',
    risk: 'لو الموقع شغال على HTTP بس، كل كلمة مرور وكوكي بتبعت مكشوفة بالكامل لأي حد على نفس الشبكة.',
    fix: {
      app: 'اطلب شهادة مجانية من Let us Not (certbot) أو من Cloudflare. لو السيرفر بتاعك على منصة استضافة، الشهادة بتتفعّل من لوحة التحكم في خطوة واحدة.',
      nginx: 'server {\n  listen 443 ssl;\n  server_name example.com;\n  ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;\n  ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;\n}',
      cloudflare: 'SSL/TLS ثم Overview: اختار Full (strict) بعد ما تركّب شهادة على السيرفر، أو Full لو الشهادة على السيرفر self-signed.'
    },
    verify: 'curl -sI https://موقعك | head -1 لازم يطلع HTTP/2 200 أو 301. ولو فشل، شوف openssl s_client -connect موقعك:443.',
    references: ['https://letsencrypt.org/']
  },
  'tls.cert.untrusted': {
    title: 'شهادة SSL غير موثوقة',
    severity: 'critical',
    category: 'tls',
    explain:
      'المتصفح مش قادر يتحقق من الشهادة: ممكن تكون موقعة من جهة غير معروفة، أو اسم النطاق مش مطابق، أو الشهادة ناقصة سلسلة الوسيط.',
    risk: 'المتصفح بيطلع صفحة تحذير حمراء، وأغلب الزوار بيمشوا. واللي بيكمّل بيبقى معرّض للاعتراض.',
    fix: {
      app: 'اتأكد إن الشهادة تشمل النطاق اللي بتفحصه (بما فيه www)، وإنك مركّب السلسلة كاملة (fullchain) مش الشهادة لوحدها.',
      nginx: 'ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;  # لازم fullchain مش cert.pem',
      apache: 'SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem\nSSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem',
      cloudflare: 'SSL/TLS ثم Overview: لو بتستخدم شهادة Cloudflare على السيرفر، اختار Full. لو السيرفر بشهادة موقعة من جهة معروفة، اختار Full (strict).'
    },
    verify: 'افتح الموقع في متصفح: مفيش تحذير. أو شغّل: openssl s_client -connect موقعك:443 -servername موقعك ثم اتأكد من Verify return code: 0 (ok).',
    references: ['https://www.ssllabs.com/ssltest/']
  },
  'tls.cert.expired': {
    title: 'شهادة SSL منتهية',
    severity: 'critical',
    category: 'tls',
    explain: 'الشهادة انتهت منذ {{days}} يوم. المتصفح بيرفضها تماماً.',
    risk: 'الموقع مش بيفتح للزوار من غير تحذير، وأي بيانات بتتبعت بتبقى معرّضة.',
    fix: {
      app: 'جدّد الشهادة فوراً. لو بتستخدم certbot: certbot renew. ولو التجديد التلقائي مش مضبوط، فعّله بـ systemctl enable --now certbot.timer.',
      cloudflare: 'لو الشهادة من Cloudflare، التجديد تلقائي. اتأكد إن SSL/TLS مضبوط على Full ومفيش شهادة قديمة على السيرفر.'
    },
    verify: 'curl -sI https://موقعك | head -1 يرجّع 200، و openSSL: openssl s_client -connect موقعك:443 2>/dev/null | openssl x509 -noout -dates.',
    references: ['https://letsencrypt.org/docs/']
  },
  'tls.cert.expiring': {
    title: 'الشهادة هتنتهي خلال {{days}} يوم',
    severity: 'high',
    category: 'tls',
    explain: 'باقي {{days}} يوم على انتهاء الشهادة. التجديد التلقائي إما مش مفعّل أو فشل في آخر محاولة.',
    risk: 'لو اليوم ده عدّى والموقع لسه شغال، بيتحول لموقع بتحذير أحمر لكل الزوار في نفس اللحظة.',
    fix: {
      app: 'شغّل التجديد يدوياً وشوف الخطأ: certbot renew --dry-run. أشهر سبب: بورت 80 مقفول فالتحدي بيفشل.',
      cloudflare: 'لو الشهادة من Cloudflare، مفيش حاجة تعملها. المشكلة يبقى في شهادة السيرفر نفسه (Origin Certificate) ودي بتتجدد من لوحة Cloudflare.'
    },
    verify: 'بعد التجديد: openssl s_client -connect موقعك:443 2>/dev/null | openssl x509 -noout -enddate، واتأكد إن التاريخ اتمد.',
    references: ['https://letsencrypt.org/docs/expiration-emails/']
  },
  'tls.protocol.weak-negotiated': {
    title: 'الاتفاق تم على بروتوكول قديم ({{protocol}})',
    severity: 'high',
    category: 'tls',
    explain: 'السيرفر قبل الاتصال بـ {{protocol}}، وده بروتوكول مكسور تشفيرياً وممنوع في المعايير الحديثة.',
    risk: 'هجمات على التشفير نفسه (BEAST, POODLE) بتبقى ممكنة، والبيانات بتبقى قابلة للفك نظرياً.',
    fix: {
      nginx: 'ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;',
      apache: 'SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLCipherSuite HIGH:!aNULL:!MD5',
      cloudflare: 'SSL/TLS ثم Edge Certificates ثم Minimum TLS Version: اختار TLS 1.2.'
    },
    verify: 'openssl s_client -connect موقعك:443 -tls1_1 لازم يفشل. وشغّل curl -sI https://موقعك وشوف البروتوكول في المتصفح (F12 ثم Security).',
    references: ['https://www.ssllabs.com/ssltest/']
  },
  'tls.protocol.legacy': {
    title: 'السيرفر بيقبل TLS 1.0 أو 1.1',
    severity: 'medium',
    category: 'tls',
    explain: 'السيرفر رد على محاولة اتصال بـ {{protocols}}. يعني البروتوكولات القديمة مفتوحة، مش بس إن عميل قديم قدر يتصل.',
    risk: 'أي جهاز قديم أو أداة هجوم يقدر يختار أضعف بروتوكول متاح ويهاجم عليه.',
    fix: {
      nginx: 'ssl_protocols TLSv1.2 TLSv1.3;',
      apache: 'SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1',
      cloudflare: 'SSL/TLS ثم Minimum TLS Version: TLS 1.2. تحذير: أي عميل قديم (Android قديم أو بوت) هيتوقف عن الاتصال.'
    },
    verify: 'openssl s_client -connect موقعك:443 -tls1 و -tls1_1 لازم الاتنين يفشلوا. وافتح الموقع في متصفح حديث: لازم يشتغل عادي.',
    references: ['https://datatracker.ietf.org/doc/rfc8996/']
  },
  'tls.cipher.weak': {
    title: 'حزمة تشفير ضعيفة ({{cipher}})',
    severity: 'medium',
    category: 'tls',
    explain: 'الاتفاق تم على {{cipher}}، وهي حزمة قديمة (RC4 أو 3DES أو CBC أو بدون تشفير).',
    risk: 'التشفير نفسه قابل للكسر أو فيه ثغرات معروفة، فاعتراض الاتصال بيبقى عملي.',
    fix: {
      nginx: 'ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;\nssl_prefer_server_ciphers off;',
      apache: 'SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384\nSSLHonorCipherOrder off',
      cloudflare: 'SSL/TLS ثم Edge Certificates: فعّل TLS 1.3، واختار Legacy Cipher Suites بحيث تكون مقفولة.'
    },
    verify: 'شغّل فحص SSL Labs على النطاق واتأكد إن التقييم B أو أعلى، وإن RC4 و 3DES مش في قائمة الحزم المقبولة.',
    references: ['https://www.ssllabs.com/ssltest/']
  },

  // ------------------------------------------------------------ cookies ----
  'cookies.secure.missing': {
    title: 'كوكي بدون خاصية Secure ({{cookie}})',
    severity: 'high',
    category: 'cookies',
    explain:
      'الكوكي {{cookie}} اتبعتت من غير Secure، يعني المتصفح ممكن يبعتها على اتصال HTTP عادي لو حصل طلب كده.',
    risk: 'أي طلب HTTP واحد (صورة، تحويل، أو محاولة اعتراض) بيبعت الكوكي مكشوفة على الشبكة.',
    fix: {
      app: "Node/Express: res.cookie('{{cookie}}', value, { secure: true, httpOnly: true, sameSite: 'lax' });\nPHP: setcookie('{{cookie}}', $value, ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']);",
      nginx: 'proxy_cookie_flags ~ secure httponly samesite=lax;',
      cloudflare: 'Transform Rule على Set-Cookie صعب ومش مستقر. الأفضل تعدّل الكود. لو مستحيل، استخدم Worker يضيف Secure على الترويسة.'
    },
    verify: 'في المتصفح: F12 ثم Application ثم Cookies، اتأكد إن عمود Secure فيه علامة صح للكوكي دي.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Cookies']
  },
  'cookies.httponly.missing': {
    title: 'كوكي بدون HttpOnly ({{cookie}})',
    severity: 'medium',
    category: 'cookies',
    explain: 'الكوكي {{cookie}} متاحة لـ JavaScript في الصفحة، لأن HttpOnly مش مفعّلة.',
    risk: 'أي ثغرة XSS واحدة بتقرا الكوكي وتبعتها للمهاجم، والجلسة بتتسرق من غير ما المستخدم يعرف.',
    fix: {
      app: "Node/Express: res.cookie('{{cookie}}', value, { httpOnly: true, secure: true, sameSite: 'lax' });\nPHP: setcookie('{{cookie}}', $value, ['httponly' => true, 'secure' => true, 'samesite' => 'Lax']);",
      nginx: 'proxy_cookie_flags ~ httponly secure samesite=lax;'
    },
    verify: 'F12 ثم Application ثم Cookies: عمود HttpOnly فيه علامة صح. وفي Console: document.cookie مش بيرجّع الكوكي دي.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Cookies']
  },
  'cookies.samesite.missing': {
    title: 'كوكي بدون SameSite ({{cookie}})',
    severity: 'medium',
    category: 'cookies',
    explain:
      'من غير SameSite، المتصفح بيبعت الكوكي {{cookie}} مع الطلبات الجاية من مواقع تانية. المتصفحات الحديثة بتعاملها كـ Lax افتراضياً، لكن ده مش مضمون على كل المتصفحات.',
    risk: 'هجوم CSRF: موقع تاني يعمل طلب باسم المستخدم من غير ما يعرف، والكوكي بتمشي معاه.',
    fix: {
      app: "Node/Express: res.cookie('{{cookie}}', value, { sameSite: 'lax', secure: true, httpOnly: true });\nPHP: setcookie('{{cookie}}', $value, ['samesite' => 'Lax', 'secure' => true, 'httponly' => true]);",
      nginx: 'proxy_cookie_flags ~ samesite=lax secure httponly;'
    },
    verify: 'F12 ثم Application ثم Cookies: عمود SameSite فيه Lax أو Strict. وجرّب تسجيل الدخول من فورم خارجي: لازم يرفض.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie/SameSite']
  },
  'cookies.samesite.none-insecure': {
    title: 'كوكي SameSite=None بدون Secure ({{cookie}})',
    severity: 'high',
    category: 'cookies',
    explain: 'SameSite=None معناها الكوكي تتبعت في كل السياقات، لكن من غير Secure المتصفح بيرفضها تماماً.',
    risk: 'الكوكي مش بتشتغل، أو — على متصفحات قديمة — بتشتغل مكشوفة على HTTP. الحالتين مشكلة.',
    fix: {
      app: "res.cookie('{{cookie}}', value, { sameSite: 'none', secure: true, httpOnly: true });  // الاثنين مع بعض دايماً",
      nginx: 'proxy_cookie_flags ~ samesite=none secure httponly;'
    },
    verify: 'F12 ثم Application: الكوكي ظاهرة وقيمتها SameSite=None و Secure معاً. لو مش ظاهرة خالص، يبقى المتصفح رفضها.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie/SameSite']
  },
  'cookies.lifetime.long': {
    title: 'كوكي عمرها طويل ({{days}} يوم)',
    severity: 'low',
    category: 'cookies',
    explain:
      'الكوكي {{cookie}} صالحة {{days}} يوم. العمر الطويل مناسب لتفضيلات العرض، لكنه خطر لأي كوكي مرتبطة بجلسة أو صلاحية.',
    risk: 'لو الكوكي اتسرقت مرة، المهاجم بيفضل داخل الحساب شهور من غير ما حد ياخد باله.',
    fix: {
      app: "خلي كوكي الجلسة أقصر (7 أو 30 يوم كتير)، واستخدم refresh token بيتجدد. وخلي كوكي التفضيلات هي الطويلة بس.",
      nginx: 'proxy_cookie_flags ~ max-age=2592000;  # 30 يوم بدل المدة الحالية'
    },
    verify: 'F12 ثم Application ثم Cookies: عمود Expires / Max-Age بيبقى بالمدة الجديدة.',
    references: ['https://developer.mozilla.org/docs/Web/HTTP/Cookies']
  }
};
