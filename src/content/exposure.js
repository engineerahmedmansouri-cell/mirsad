// Exposed file and endpoint findings.

export const exposureContent = {
  'paths.git.exposed': {
    title: 'مجلد .git مكشوف ({{path}})',
    severity: 'critical',
    category: 'paths',
    explain:
      'مجلد .git هو تاريخ المشروع كامل: كل نسخة من كل ملف، وكل ما كتبته في أي كوميت، وكل ما مسحته. الموقع بيرجّعه لأي حد يطلبه.',
    risk: 'مصدر الكود بالكامل ممكن يتنزّل بأمر واحد. واللي بياخد الكود بياخد معاه أي مفتاح أو كلمة مرور كانت مكتوبة في أي وقت.',
    fix: {
      nginx: 'location ~ /\\.(git|svn|hg) {\n  deny all;\n  return 404;\n}\nlocation ~ /\\.(env|env\\..*)$ {\n  deny all;\n  return 404;\n}',
      apache: '<DirectoryMatch "/\\.(git|svn|hg)">\n  Require all denied\n</DirectoryMatch>',
      netlify: '# ملف _headers في جذر المشروع\n/.git/*\n  status: 404\n/.env*\n  status: 404',
      cloudflare: 'WAF ثم Custom Rules: لو المسار يحتوي /.git أو /.env، نفّذ Block. طبقة تانية فوق السيرفر، مش بديل عن إصلاحه.'
    },
    verify: 'اطلب المسار من جديد: curl -s -o /dev/null -w "%{http_code}" https://موقعك/.git/HEAD لازم يطلع 404 أو 403، مش 200.',
    references: ['https://git-scm.com/book/en/v2/Git-Internals-Plumbing-and-Porcelain']
  },
  'paths.env.exposed': {
    title: 'ملف متغيرات البيئة مكشوف ({{path}})',
    severity: 'critical',
    category: 'paths',
    explain:
      'ملف .env هو مكان مفاتيح قواعد البيانات وواجهات الدفع والبريد. وجوده على الويب معناه إن كل مفتاح جواه لازم يتعامل كمسروب.',
    risk: 'وصول مباشر لقاعدة البيانات، أو استخدام مفاتيح دفع وبريد باسمك. ده أخطر شيء ممكن يظهر في فحص.',
    fix: {
      nginx: 'location ~ /\\.env {\n  deny all;\n  return 404;\n}',
      apache: '<FilesMatch "^\\.env">\n  Require all denied\n</FilesMatch>',
      app: 'انقل المفاتيح لمتغيرات بيئة على المنصة نفسها (Vercel Environment Variables، أو ملف خارج مجلد الويب). ولو الملف كان مكشوف، بدّل كل مفتاح جواه فوراً.'
    },
    verify: 'curl -s -o /dev/null -w "%{http_code}" https://موقعك/.env لازم يطلع 404. واتأكد إن كل مفتاح كان جواه اتغيّر.',
    references: ['https://12factor.net/config']
  },
  'paths.svn.exposed': {
    title: 'مجلد .svn مكشوف ({{path}})',
    severity: 'high',
    category: 'paths',
    explain: 'مجلد .svn بيحتوي نسخة من الملفات الأصلية وأحياناً بيانات الدخول للسيرفر.',
    risk: 'الكود المصدري ومعلومات الاتصال بالسيرفر بتتسرّب.',
    fix: {
      nginx: 'location ~ /\\.svn {\n  deny all;\n  return 404;\n}',
      apache: '<DirectoryMatch "/\\.svn">\n  Require all denied\n</DirectoryMatch>'
    },
    verify: 'curl -s -o /dev/null -w "%{http_code}" https://موقعك/.svn/entries لازم يطلع 404.',
    references: ['https://httpd.apache.org/docs/2.4/mod/core.html']
  },
  'paths.ds-store.exposed': {
    title: 'ملف .DS_Store مكشوف ({{path}})',
    severity: 'low',
    category: 'paths',
    explain: 'الملف ده بيتكوّن تلقائياً على أجهزة Mac وبيحتوي أسماء الملفات والمجلدات في الفولدر اللي اترفع منه.',
    risk: 'مش تسريب خطير بنفسه، لكنه خريطة للموقع بتوصل لأي حد، وبيوصل اسم ملفات انت مفكرها مخفية.',
    fix: {
      nginx: 'location ~ /\\.DS_Store {\n  deny all;\n  return 404;\n}',
      netlify: '# في _headers\n/.DS_Store\n  status: 404',
      app: 'امسح الملف من مجلد النشر، وضيف .DS_Store إلى .gitignore عشان ميرجعش تاني.'
    },
    verify: 'curl -s -o /dev/null -w "%{http_code}" https://موقعك/.DS_Store لازم يطلع 404.',
    references: ['https://en.wikipedia.org/wiki/.DS_Store']
  },
  'paths.backup.exposed': {
    title: 'نسخة احتياطية مكشوفة ({{path}})',
    severity: 'critical',
    category: 'paths',
    explain:
      'ملف نسخة احتياطية (zip أو sql أو bak) متاح للتحميل. النسخة دي عادةً فيها قاعدة البيانات كاملة أو الكود كامل.',
    risk: 'كل بيانات المستخدمين في ملف واحد، بأمر واحد. ده أخطر من ثغرة قاعدة بيانات لأن مفيش أي تسجيل للوصول.',
    fix: {
      nginx: 'location ~* \\.(zip|sql|bak|tar|tar\\.gz|tgz|rar|7z|dump)$ {\n  deny all;\n  return 404;\n}',
      apache: '<FilesMatch "\\.(zip|sql|bak|tar|tar\\.gz|tgz|rar|7z|dump)$">\n  Require all denied\n</FilesMatch>',
      app: 'انقل النسخ الاحتياطية خارج مجلد الويب تماماً (S3 أو تخزين منفصل)، وخلي الوصول ليها بمفتاح مش بالرابط.'
    },
    verify: 'اطلب المسار من جديد: لازم 404. واتأكد إن مجلد الويب مفيهوش أي ملف نسخة احتياطية بـ ls -R.',
    references: ['https://owasp.org/www-project-top-ten/']
  },
  'paths.sourcemap.exposed': {
    title: 'ملف source map مكشوف ({{path}})',
    severity: 'medium',
    category: 'paths',
    explain:
      'ملف الـ map بيربط الكود المضغوط بالكود الأصلي بأسماء المتغيرات والتعليقات. مفيد جداً للمطور، ومفيد جداً لمن بيقرا موقعك.',
    risk: 'الكود المصدري بيتقرا كامل، وأي منطق داخلي أو رابط داخلي أو مفتاح مدفون في الكود بيظهر.',
    fix: {
      app: 'في إعدادات البناء: Webpack devtool=false للإنتاج، Vite build.sourcemap=false. أو ارفع الـ map على تخزين خاص واربطه بأداة تتبع الأخطاء بس.',
      nginx: 'location ~* \\.map$ {\n  deny all;\n  return 404;\n}',
      netlify: '# في _headers\n/*.map\n  status: 404'
    },
    verify: 'curl -s -o /dev/null -w "%{http_code}" https://موقعك/<اسم-الملف>.map لازم يطلع 404، والموقع لازم يفضل شغال.',
    references: ['https://developer.mozilla.org/docs/Tools/Debugger/How_to/Use_a_source_map']
  },
  'paths.directory-listing': {
    title: 'عرض محتويات مجلد (directory listing)',
    severity: 'medium',
    category: 'paths',
    explain: 'السيرفر بيعرض قايمة ملفات المجلد لأي حد يفتحه، بدل ما يرجّع صفحة أو خطأ 404.',
    risk: 'أي ملف اتحط في المجلد بالغلط بيتشاف: نسخ، ملفات مؤقتة، صور قديمة، ملفات إعداد.',
    fix: {
      nginx: 'autoindex off;  # القيمة الافتراضية، اتأكد إنها مش متفعّلة في أي location',
      apache: 'Options -Indexes',
      netlify: '# Netlify مش بيعرض قوايم مجلدات. لو ظهرت، يبقى الملفات مرفوعة في مكان تاني.'
    },
    verify: 'افتح رابط المجلد: لازم صفحة 403 أو 404، مش قايمة ملفات.',
    references: ['https://nginx.org/en/docs/http/ngx_http_autoindex_module.html']
  },
  'paths.phpinfo.exposed': {
    title: 'صفحة phpinfo مكشوفة ({{path}})',
    severity: 'high',
    category: 'paths',
    explain:
      'صفحة phpinfo بتعرض نسخة PHP، والإضافات، ومسارات السيرفر، وأحياناً متغيرات البيئة بما فيها مفاتيح.',
    risk: 'خريطة كاملة للاستغلال: النسخة اللي عليها ثغرة معروفة، والمسارات، والمفاتيح. المهاجم بيوفر وقت كبير.',
    fix: {
      app: 'امسح الملف من السيرفر نهائياً. مش إخفاء، حذف. ولو محتاجه للفحص، شغّله من سطر الأوامر: php -i.',
      nginx: 'location = /phpinfo.php {\n  deny all;\n  return 404;\n}'
    },
    verify: 'curl -s -o /dev/null -w "%{http_code}" https://موقعك/phpinfo.php لازم يطلع 404.',
    references: ['https://www.php.net/manual/en/function.phpinfo.php']
  },
  'paths.debug.endpoint': {
    title: 'نقطة تشخيص مكشوفة ({{path}})',
    severity: 'high',
    category: 'paths',
    explain:
      'نقطة تشخيص (server-status أو actuator أو elmah) متاحة للعامة. دي أدوات مطورين، وبتعرض حالة السيرفر وبياناته الداخلية.',
    risk: 'بيانات داخلية عن الاتصالات وقاعدة البيانات والإعدادات، وأحياناً مسارات تنفيذ أوامر.',
    fix: {
      nginx: 'location ~ ^/(server-status|server-info|actuator) {\n  allow 127.0.0.1;\n  deny all;\n}',
      apache: '<Location /server-status>\n  Require local\n</Location>',
      app: 'في Spring Boot: management.endpoints.web.exposure.include=health فقط، وmanagement.server.port مختلف. وفي ASP.NET: <deployment retail="true" /> في web.config.'
    },
    verify: 'من خارج السيرفر: curl -s -o /dev/null -w "%{http_code}" https://موقعك/server-status لازم يطلع 403 أو 404.',
    references: ['https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html']
  },
  'paths.admin.panel': {
    title: 'لوحة تحكم متاحة للعامة ({{path}})',
    severity: 'low',
    category: 'paths',
    explain:
      'لوحة إدارة (WordPress أو Adminer أو ما شابه) مفتوحة من الإنترنت. ده مش ثغرة في حد ذاته، لكنه سطح هجوم معروف.',
    risk: 'كل محاولات تخمين كلمة المرور بتتوجه للمكان ده. ولاحظ إن المحاولات مش هتظهر هنا — الأداة مش بتجرب أي كلمة مرور.',
    fix: {
      nginx: 'location = /wp-login.php {\n  allow 203.0.113.10;  # IP بتاعك\n  deny all;\n}',
      apache: '<Files "wp-login.php">\n  Require ip 203.0.113.10\n</Files>',
      cloudflare: 'WAF ثم Custom Rules: على مسار /wp-login.php أو /admin، اسمح بالـ IP بتاعك وامنع الباقي. وأضف Access (Zero Trust) لو متاح.'
    },
    verify: 'من شبكة تانية: افتح الرابط لازم يطلع 403. ومن شبكتك: لازم يفتح عادي.',
    references: ['https://owasp.org/www-community/attacks/Brute_force_attack']
  },
  'paths.crossdomain.permissive': {
    title: 'crossdomain.xml بيسمح لأي دومين',
    severity: 'low',
    category: 'paths',
    explain: 'ملف crossdomain.xml قديم وبيتحكم في وصول Flash. القيمة الحالية بتسمح لأي دومين في الدنيا.',
    risk: 'لو فيه أي محتوى Flash قديم، أي موقع يقدر يقرا ردود موقعك. الملف نفسه بقى بلا استخدام في المتصفحات الحديثة.',
    fix: {
      app: 'لو مش محتاجه، امسحه. لو محتاجه، حدد الدومينات المسموحة بالاسم بدل النجم.',
      nginx: 'location = /crossdomain.xml {\n  return 404;\n}'
    },
    verify: 'curl -s https://موقعك/crossdomain.xml | grep -c "domain=\\"\\*\\"" لازم يطلع 0 أو الملف 404.',
    references: ['https://www.adobe.com/devnet-docs/acrobatetk/tools/AppSec/CrossDomain.html']
  },
  'paths.security-txt.missing': {
    title: 'ملف security.txt غير موجود',
    severity: 'info',
    category: 'paths',
    explain:
      'ملف /.well-known/security.txt بيقول للباحثين في الأمن: مين يتواصل معاه لو لقى ثغرة، وإزاي. من غيره، الباحث هيبعت لأي إيميل أو ينشر الثغرة.',
    risk: 'بلاغات الثغرات بتوصل لمكان غلط، أو بتتنشر علناً قبل ما تلحق تصلحها.',
    fix: {
      app: 'اعمل ملف .well-known/security.txt فيه:\nContact: mailto:security@موقعك\nExpires: 2027-12-31T00:00:00.000Z\nPreferred-Languages: ar, en\nCanonical: https://موقعك/.well-known/security.txt'
    },
    verify: 'curl -s https://موقعك/.well-known/security.txt لازم يرجّع محتوى الملف بـ 200 و content-type نصي.',
    references: ['https://www.rfc-editor.org/rfc/rfc9116']
  }
};
