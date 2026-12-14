// Findings for the port check and content discovery.

export const discoveryContent = {
  'ports.open.high-risk': {
    title: 'منفذ حساس مفتوح على الإنترنت ({{port}} — {{service}})',
    severity: 'high',
    category: 'ports',
    explain:
      'الاتصال على المنفذ {{port}} ({{service}}) اتقبل من الإنترنت. المنفذ ده مش المفروض يكون متاح للعامة.',
    risk: 'قاعدة بيانات أو خدمة إدارة مكشوفة على الإنترنت = محاولات تخمين كلمة مرور من كل مكان، وثغرات الخدمة نفسها بتبقى قابلة للاستغلال مباشرة.',
    fix: {
      app: 'اقفل المنفذ من جدار الحماية واتركه على الشبكة الداخلية بس:\n# Ubuntu/Debian\nsudo ufw deny {{port}}/tcp\n# أو من لوحة الاستضافة: Security Group / Firewall، وامنع 0.0.0.0/0 على المنفذ ده',
      cloudflare: 'Cloudflare مش بيحمي المنافذ غير 80 و 443 و 8443 (والمنافذ اللي في Spectrum). لازم تقفل المنفذ من السيرفر أو من جدار الحماية بتاع السحابة.'
    },
    verify: 'من شبكة تانية (مش شبكتك): nc -vz موقعك {{port}} لازم يفشل أو يعطي timeout. ومن داخل السيرفر: ss -ltnp | grep {{port}}',
    references: ['https://owasp.org/www-community/attacks/Port_Scanning']
  },
  'ports.open.other': {
    title: 'منفذ إضافي مفتوح ({{port}} — {{service}})',
    severity: 'medium',
    category: 'ports',
    explain: 'المنفذ {{port}} ({{service}}) مفتوح ومقبول من الإنترنت. مش بالضرورة مشكلة، لكنه سطح إضافي لازم يكون مقصود.',
    risk: 'كل منفذ مفتوح بيتفحص تلقائياً من البوتات كل يوم. لو الخدمة قديمة أو إعدادها افتراضي، بتبقى هدف سهل.',
    fix: {
      app: 'لو الخدمة مش محتاجة تكون على الإنترنت: اقفلها من جدار الحماية. لو محتاجة، اتأكد إن فيها مصادقة قوية وتحديثات.\n# Ubuntu\nsudo ufw deny {{port}}/tcp',
      nginx: 'لو الخدمة خلف nginx، اربطها على 127.0.0.1 بس:\nproxy_pass http://127.0.0.1:{{port}};'
    },
    verify: 'من خارج شبكتك: nc -vz موقعك {{port}}. واتأكد إن الخدمة بتشتغل من مكانها الصح بعد الإغلاق.',
    references: ['https://www.cisa.gov/cybersecurity-best-practices']
  },
  'discovery.path.sensitive': {
    title: 'مسار حساس متاح ({{path}})',
    severity: 'medium',
    category: 'paths',
    explain:
      'المسار {{path}} رجّع رد ناجح، واسمه من الأسماء اللي بتحتوي ملفات إعداد أو إدارة أو نسخ احتياطية.',
    risk: 'حسب الملف اللي وراه: ممكن يكون لوحة إدارة بلا حماية، أو ملف إعداد، أو مجلد نسخ احتياطية.',
    fix: {
      nginx: 'location = {{path}} {\n  deny all;\n  return 404;\n}',
      apache: '<Location "{{path}}">\n  Require all denied\n</Location>',
      app: 'افتح المسار بنفسك وشوف إيه اللي بيرجّعه. لو ملف مش المفروض يكون على الويب، امسحه من السيرفر مش تخفيه.'
    },
    verify: 'اطلب المسار من جديد: لازم 404 أو 403. ولو كان ملف إعداد، اتأكد إن أي مفتاح جواه اتغيّر.',
    references: ['https://owasp.org/www-project-top-ten/']
  },
  'discovery.path.found': {
    title: 'مسار موجود ({{path}})',
    severity: 'info',
    category: 'paths',
    explain:
      'المسار {{path}} موجود ورد بغير صفحة الخطأ العامة. ده مش نتيجة بحد ذاتها، لكنه جزء من خريطة الموقع اللي أي حد يقدر يشوفها.',
    risk: 'المسارات القديمة أو التجريبية بتتنسى، وبتفضل شغالة بعد ما تتقفل الحماية في المكان الأساسي.',
    fix: {
      app: 'راجع المسار: لو مش مستخدم، امسحه. لو مستخدم، اتأكد إنه محمي بالشكل الصح.'
    },
    verify: 'افتح المسار وشوف محتواه. القرار هنا قرار صاحب الموقع، مش الأداة.',
    references: ['https://owasp.org/www-community/attacks/Forced_browsing']
  },
  'discovery.waf-stopped': {
    title: 'فحص المسارات توقف لأن الموقع رد بمنع متكرر',
    severity: 'info',
    category: 'paths',
    explain:
      'الموقع رد بـ 403 أو 429 أو 503 عدد مرات متتالي، فالأداة وقفت فحص المسارات. ده غالباً جدار حماية (WAF) بيحمي الموقع.',
    risk: 'مفيش خطر هنا — ده سلوك صح. بس معناه إن نتيجة فحص المسارات ناقصة، ومينفعش تعتبرها كاملة.',
    fix: {
      app: 'لو بتفحص موقعك وبتستخدم Cloudflare أو WAF، ضيف الـ IP بتاعك لقايمة السماح مؤقتاً عشان الفحص يكمل. بعد الفحص شيله.'
    },
    verify: 'أعد الفحص من IP مسموح، وشوف عدد المسارات اللي اتراجعت في التقرير.',
    references: ['https://owasp.org/www-community/attacks/Denial_of_Service']
  }
};
