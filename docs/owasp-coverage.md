# تغطية OWASP — WSTG و ASVS

الملف ده بيتولّد من `docs/coverage.json` بالأمر `npm run coverage`. أي فحص جديد في الأداة لازم
يتربط ببند هنا، وإلا الـ CI بيفشل — عشان الخريطة متبقى قديمة بصمت.

المعايير: **OWASP Web Security Testing Guide v4.2** و **OWASP Application Security Verification
Standard 4.0.3**. الأرقام بتاعة البنود هي بتاعة المعيار. الوصف العربي ملخّص من عندي، مش ترجمة رسمية.

**الحالة الحالية: 20 مغطى، 27 جزئي، 18 غير مغطى، 39 خارج النطاق — من 104 بند.**

القراءة الصح للجدول: "مغطى" معناه إن الفحص بيرصد الحالة دي على موقع شغال من بره. "جزئي" معناه إن
جزء من البند بس اللي بيتفحص، والجزء الناقص مكتوب. "خارج النطاق" معناه إن البند محتاج حاجة مش من
حق أداة قراءة فقط — جلسة مسجّلة، أو حقن، أو تعديل بيانات — والسبب مكتوب في كل سطر.

## الملخص

| المجموعة | البنود | مغطى | جزئي | غير مغطى | خارج النطاق |
| --- | --- | --- | --- | --- | --- |
| WSTG-INFO | 10 | 4 | 5 | 1 | 0 |
| WSTG-CONF | 10 | 4 | 2 | 4 | 0 |
| WSTG-IDNT | 5 | 0 | 1 | 4 | 0 |
| WSTG-ATHN | 10 | 0 | 2 | 1 | 7 |
| WSTG-ATHZ | 4 | 0 | 1 | 0 | 3 |
| WSTG-SESS | 9 | 1 | 4 | 0 | 4 |
| WSTG-INPV | 17 | 0 | 1 | 1 | 15 |
| WSTG-ERRH | 2 | 2 | 0 | 0 | 0 |
| WSTG-CRYP | 4 | 1 | 2 | 1 | 0 |
| WSTG-BUSL | 9 | 0 | 4 | 0 | 5 |
| WSTG-CLNT | 14 | 2 | 3 | 6 | 3 |
| WSTG-APIT | 3 | 0 | 1 | 0 | 2 |
| MIRSAD-EMAIL | 5 | 4 | 1 | 0 | 0 |
| MIRSAD-EXTRA | 2 | 2 | 0 | 0 | 0 |

## التفاصيل

### WSTG-INFO

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-INFO-01 | البحث في محركات البحث وكشف المعلومات المنشورة | غير مغطى | — | بيحتاج بحث OSINT في محركات البحث ومصادر خارجية، مش طلبات على الموقع. مكانه أداة استطلاع مش فاحص. |
| WSTG-INFO-02 | بصمة السيرفر | مغطى | `info.server-version` `info.powered-by` |  |
| WSTG-INFO-03 | مراجعة ملفات السيرفر الوصفية (robots، sitemap، security.txt) | جزئي | `paths.security-txt.missing` `paths.admin.panel` | بيتقرا robots.txt ويحترمه، وبيتفحص security.txt. sitemap.xml بيتجاب كمسار بس، مش بيتحلل كخريطة. |
| WSTG-INFO-04 | تعداد التطبيقات على نفس السيرفر | جزئي | `related` | فيه جرد للنطاقات المرتبطة من سجلات الشهادات. تعداد الـ virtual hosts على نفس العنوان مش موجود. |
| WSTG-INFO-05 | مراجعة محتوى الصفحات والمفاتيح المسرّبة في الأصول | مغطى | `info.meta-generator` `secrets.aws.access-key` `secrets.openai.key` `secrets.anthropic.key` `secrets.stripe.secret-key` `secrets.stripe.publishable` `secrets.supabase.service-role` `secrets.supabase.secret-key` `secrets.supabase.publishable` `secrets.github.token` `secrets.slack.token` `secrets.google.api-key` `secrets.private-key` `discovery.admin-surface` | بيقرا وسم generator، ويفحص حزم الجافاسكريبت والسكربتات المدمجة بحثاً عن مفاتيح بأنماط معروفة، ومقنّعة في التقرير. تعليقات HTML اللي فيها ملاحظات مطورين مش بتتحلل. |
| WSTG-INFO-06 | تحديد نقاط الدخول | مغطى | `crawl` |  |
| WSTG-INFO-07 | رسم مسارات التنفيذ | جزئي | `crawl` | الزحف بيوصل 10 صفحات بعمق 2. موقع كبير بيتقص، والتقرير بيقول كده. |
| WSTG-INFO-08 | بصمة إطار العمل | مغطى | `info.powered-by` `info.framework-version` `cve` |  |
| WSTG-INFO-09 | بصمة التطبيق نفسه | جزئي | `cve` `wp.version.detected` | التقنيات والإصدارات بتتقرا من ترويسات وملفات. البصمة الاعتمادية الكاملة (سلوك، أخطاء، ترتيب) مش موجودة. |
| WSTG-INFO-10 | رسم بنية التطبيق | جزئي | `crawl` `related` | خريطة صفحات ونماذج. مفيش رسم للخدمات الخلفية أو العلاقات بين المكونات. |

### WSTG-CONF

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-CONF-01 | إعداد البنية التحتية للشبكة | غير مغطى | — | محتاج وصول للسيرفر أو للشبكة من جوه. |
| WSTG-CONF-02 | إعداد منصة التطبيق والترويسات الأمنية | مغطى | `info.server-version` `info.powered-by` `info.framework-version` `info.verbose-error` `paths.debug.endpoint` `headers.csp.missing` `headers.csp.report-only` `headers.csp.meta-only` `headers.csp.no-script-directive` `headers.csp.unsafe-inline` `headers.csp.unsafe-eval` `headers.csp.wildcard` `headers.csp.data-script` `headers.csp.no-object-src` `headers.csp.no-base-uri` `headers.csp.no-upgrade-insecure` `headers.nosniff.missing` `headers.referrer.missing` `headers.referrer.unsafe` `headers.permissions-policy.missing` | الترويسات الأمنية بجودتها (سياسة CSP نفسها، مش وجودها)، وإصدارات ظاهرة، ورسائل خطأ مفصلة، ونقاط تشخيص مفتوحة. |
| WSTG-CONF-03 | معالجة امتدادات الملفات | جزئي | `paths.sourcemap.exposed` `paths.backup.exposed` `paths.ds-store.exposed` `paths.svn.exposed` `paths.phpinfo.exposed` `paths.directory-listing` | امتدادات حساسة معروفة بس. سلوك السيرفر مع امتدادات غريبة (مثل .php.jpg) محتاج رفع ملفات. |
| WSTG-CONF-04 | ملفات النسخ الاحتياطي والملفات المرجعية | مغطى | `paths.backup.exposed` `paths.git.exposed` `paths.env.exposed` `paths.svn.exposed` `paths.ds-store.exposed` `discovery.path.sensitive` `discovery.path.found` |  |
| WSTG-CONF-05 | واجهات الإدارة | جزئي | `paths.admin.panel` `wp.readme.exposed` `wp.xmlrpc.enabled` `wp.rest-api.open` `paths.phpinfo.exposed` `paths.directory-listing` | بيقول إن لوحة إدارة موجودة ومتاحة. جودة الحماية نفسها (كلمة مرور، 2FA) مش بتتفحص. |
| WSTG-CONF-06 | طرق HTTP المسموحة | غير مغطى | — | الأداة بتبعت GET و HEAD بس بالتصميم. فحص OPTIONS و TRACE والطرق الغريبة مش موجود؛ إضافته طلب واحد لكل مسار ومش خطرة، وموجودة على الخريطة. |
| WSTG-CONF-07 | HSTS — إجبار المتصفح على HTTPS | مغطى | `headers.hsts.missing` `headers.hsts.disabled` `headers.hsts.max-age-short` `headers.hsts.no-subdomains` `headers.hsts.no-preload` |  |
| WSTG-CONF-08 | سياسة النطاقات المتقاطعة (crossdomain.xml) | مغطى | `paths.crossdomain.permissive` |  |
| WSTG-CONF-09 | صلاحيات الملفات | غير مغطى | — | محتاج وصول للسيرفر أو للشبكة من جوه. |
| WSTG-CONF-10 | الاستيلاء على النطاقات الفرعية | غير مغطى | — | بيحتاج تحليل سجلات CNAME وقاعدة بصمات لمزوّدي الاستضافة. الأداة بتحل A و AAAA بس، ووجود نطاق لا يحل إلى عنوان بيتقال كملاحظة مش كنتيجة. |

### WSTG-IDNT

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-IDNT-01 | تعريف الأدوار والصلاحيات | غير مغطى | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-IDNT-02 | تسجيل المستخدمين | غير مغطى | — | بيغيّر بيانات على السيرفر، ومش من حق أداة فحص. محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-IDNT-03 | إنشاء الحسابات وتخصيصها | غير مغطى | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-IDNT-04 | تعداد الحسابات وأسماء المستخدمين | جزئي | `wp.user-enumeration.json` `wp.user-enumeration.author` | تعداد المستخدمين مغطى في WordPress من مسارين. التعداد العام (رسائل تسجيل الدخول، فروق التوقيت) محتاج تجربة تسجيل دخول. |
| WSTG-IDNT-05 | سياسة أسماء المستخدمين | غير مغطى | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |

### WSTG-ATHN

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-ATHN-01 | نقل بيانات الدخول على قناة مشفرة | جزئي | `headers.https.redirect-missing` `cookies.secure.missing` `assets.form.insecure` | بيتأكد إن الموقع بيحوّل لـ HTTPS وإن النماذج مش بتبعت على http. مش بيجرّب تسجيل دخول فعلي. |
| WSTG-ATHN-02 | كلمات المرور الافتراضية | خارج النطاق | — | تجربة كلمات مرور = تخمين. ممنوع في الأداة دي. |
| WSTG-ATHN-03 | قفل الحساب بعد المحاولات | خارج النطاق | — | بيحتاج محاولات دخول فاشلة متكررة. |
| WSTG-ATHN-04 | تجاوز مخطط المصادقة | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-ATHN-05 | خاصية تذكر كلمة المرور | جزئي | `cookies.lifetime.long` `cookies.httponly.missing` | عمر الكوكيز وخصائصها بس. منطق التجديد والتحقق مش بيتفحص. |
| WSTG-ATHN-06 | تخزين المتصفح لبيانات الدخول | غير مغطى | — | بيحتاج تنفيذ جافاسكريبت في المتصفح وقراءة الكاش، وده محتاج متصفح مأتمت مش فاحص HTTP. |
| WSTG-ATHN-07 | سياسة كلمة المرور | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-ATHN-08 | أسئلة الأمان | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-ATHN-09 | إعادة تعيين كلمة المرور | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. وبيغيّر حالة الحساب. |
| WSTG-ATHN-10 | قنوات مصادقة أضعف | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |

### WSTG-ATHZ

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-ATHZ-01 | تجاوز المسار وتضمين الملفات | خارج النطاق | — | بيحتاج حقن مسارات (../) في الطلبات، والأداة بتطلب مسارات ثابتة بس. |
| WSTG-ATHZ-02 | تجاوز مخطط الصلاحيات | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-ATHZ-03 | تصعيد الامتيازات | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-ATHZ-04 | الوصول المباشر لكائنات غير مصرّح بها (IDOR) | جزئي | `crawl` | الخريطة بتعلّم المعرّفات الرقمية المتسلسلة وتكتب السؤال. التأكيد محتاج حسابين ومقارنة، وده شغل بشري. |

### WSTG-SESS

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-SESS-01 | مخطط إدارة الجلسة | جزئي | `cookies.secure.missing` `cookies.httponly.missing` `cookies.samesite.missing` | خصائص الكوكيز بس. توليد المعرّف نفسه وعشوائيته مش بيتفحصوا. |
| WSTG-SESS-02 | خصائص كوكيز الجلسة | مغطى | `cookies.secure.missing` `cookies.httponly.missing` `cookies.samesite.missing` `cookies.samesite.none-insecure` `cookies.lifetime.long` |  |
| WSTG-SESS-03 | تثبيت الجلسة | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-SESS-04 | متغيرات الجلسة المكشوفة | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-SESS-05 | تزوير الطلبات عبر المواقع (CSRF) | جزئي | `cookies.samesite.missing` `crawl` | بيتحقق من SameSite ومن وجود توكن في الفورمات، وبيعلّم الفورمات اللي مفيهاش. التأكيد محتاج إرسال طلب من أصل تاني بجلسة حقيقية. |
| WSTG-SESS-06 | وظيفة تسجيل الخروج | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-SESS-07 | مدة انتهاء الجلسة | جزئي | `cookies.lifetime.long` | عمر الكوكي المعلن. انتهاء الجلسة على السيرفر مش ظاهر من بره. |
| WSTG-SESS-08 | ارتباك الجلسة (session puzzling) | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-SESS-09 | اختطاف الجلسة | جزئي | `cookies.secure.missing` `cookies.httponly.missing` `headers.https.redirect-missing` | العوامل اللي بتسهّل الاختطاف (كوكي غير محمية، HTTP مفتوح). الاختطاف نفسه مش بيتجرّب. |

### WSTG-INPV

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-INPV-01 | XSS المنعكس | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-02 | XSS المخزّن | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-03 | التلاعب بطريقة HTTP | غير مغطى | — | نفس سبب WSTG-CONF-06: الأداة بتبعت GET و HEAD بس. فحص الطرق على مسار واحد إضافة صغيرة ومكتوبة في الخريطة. |
| WSTG-INPV-04 | تلوث معاملات HTTP | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-05 | حقن SQL | جزئي | `active.sqli.error` `active.sqli.boolean` `active.summary` | كشف فقط: خطأ قاعدة بيانات بعد علامة تنصيص، وفرق بين شرط صحيح وشرط خاطئ. مفيش استخراج بيانات، والنوع الأعمى الزمني مش مغطى. مقفول افتراضياً وبيحتاج تفويض صريح. |
| WSTG-INPV-06 | حقن LDAP | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-07 | حقن XML | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-08 | حقن SSI | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-09 | حقن XPath | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-10 | حقن IMAP و SMTP | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-11 | حقن الكود | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-12 | حقن الأوامر | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-13 | ثغرة نص التنسيق (format string) | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-14 | الثغرات المتأخرة (incubated) | خارج النطاق | — | محتاجة تخزين payload وتشغيله بعدين، وده تغيير حالة على السيرفر. |
| WSTG-INPV-15 | تقسيم وتهريب طلبات HTTP | خارج النطاق | — | بيحتاج طلبات مشوّهة عمداً، وممكن تأثر على وسطاء في النص. |
| WSTG-INPV-16 | حقن ORM | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-INPV-17 | XXE — حقن كيانات خارجية في XML | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |

### WSTG-ERRH

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-ERRH-01 | رسائل الخطأ | مغطى | `info.verbose-error` |  |
| WSTG-ERRH-02 | تتبع المكدس (stack traces) | مغطى | `info.verbose-error` |  |

### WSTG-CRYP

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-CRYP-01 | إعداد TLS | مغطى | `tls.cert.untrusted` `tls.cert.expired` `tls.cert.expiring` `tls.protocol.legacy` `tls.protocol.weak-negotiated` `tls.cipher.weak` `tls.https.unavailable` `headers.https.redirect-missing` |  |
| WSTG-CRYP-02 | هجوم padding oracle | غير مغطى | — | بيحتاج تعديل ciphertext وإعادة إرساله آلاف المرات. ده تعديل على البيانات مش قراءة. |
| WSTG-CRYP-03 | بيانات حساسة على قناة غير مشفرة | جزئي | `assets.mixed-content` `assets.form.insecure` `headers.https.redirect-missing` | بيتحقق من الموارد والنماذج على http. محتوى الرد نفسه مش بيتحلل لبيانات حساسة. |
| WSTG-CRYP-04 | تشفير ضعيف | جزئي | `tls.cipher.weak` | حزم TLS الضعيفة بس. تشفير البيانات جوه التطبيق (هاش، مفاتيح) مش ظاهر من بره. |

### WSTG-BUSL

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-BUSL-01 | التحقق من صحة بيانات منطق العمل | جزئي | `crawl` | بيعلّم الحقول اللي جاية من المتصفح (سعر، دور، معرّف) ويسأل السؤال. الحكم محتاج مراجعة بشرية. |
| WSTG-BUSL-02 | القدرة على تزوير الطلبات | جزئي | `crawl` | نفس السبب: خريطة وحقول مخفية، مش تأكيد. |
| WSTG-BUSL-03 | فحص السلامة (integrity) | جزئي | `crawl` `assets.sri.missing` | SRI للسكربتات، وحقول مخفية في النماذج. تحقق السلامة على السيرفر مش ظاهر. |
| WSTG-BUSL-04 | توقيت العملية | خارج النطاق | — | بيحتاج إعادة تنفيذ العملية بترتيب ووقت مختلفين. |
| WSTG-BUSL-05 | عدد مرات استخدام الوظيفة | خارج النطاق | — | بيحتاج تنفيذ العملية فعلياً أكثر من مرة. |
| WSTG-BUSL-06 | الالتفاف على سير العمل | خارج النطاق | — | بيحتاج تنفيذ خطوات العملية وتخطيها. |
| WSTG-BUSL-07 | الحماية من إساءة استخدام التطبيق | جزئي | `discovery.waf-stopped` | الأداة بتلاحظ وجود WAF لما توقف الفحص. تغطية الحماية نفسها مش قابلة للقياس من بره. |
| WSTG-BUSL-08 | رفع ملفات بأنواع غير متوقعة | خارج النطاق | — | بيغيّر بيانات على السيرفر، ومش من حق أداة فحص. |
| WSTG-BUSL-09 | رفع ملفات ضارة | خارج النطاق | — | بيغيّر بيانات على السيرفر، ومش من حق أداة فحص. |

### WSTG-CLNT

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-CLNT-01 | XSS في DOM | غير مغطى | — | بيحتاج تشغيل جافاسكريبت الصفحة وتحليل مسارات الـ sink، وده محتاج متصفح مأتمت. |
| WSTG-CLNT-02 | تنفيذ جافاسكريبت | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-CLNT-03 | حقن HTML | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-CLNT-04 | إعادة توجيه من جانب العميل | غير مغطى | — | بيحتاج قراءة السكربتات وتحليل مسارات الـ redirect، وده تحليل كود مش فحص HTTP. |
| WSTG-CLNT-05 | حقن CSS | خارج النطاق | — | محتاج إرسال payloads بتعدّل الطلب، والأداة قراءة فقط بالتصميم. |
| WSTG-CLNT-06 | التلاعب بالموارد | جزئي | `assets.sri.missing` | بيتحقق من SRI للسكربتات الخارجية. تغيير المورد نفسه مش بيتجرّب. |
| WSTG-CLNT-07 | مشاركة الموارد عبر الأصول (CORS) | مغطى | `cors.origin-reflected` `cors.origin-null` `cors.wildcard-credentials` `cors.wildcard` |  |
| WSTG-CLNT-08 | Flash عبر المواقع | جزئي | `paths.crossdomain.permissive` | ملف crossdomain.xml بس. Flash نفسه مش موجود في المتصفحات الحديثة. |
| WSTG-CLNT-09 | clickjacking | مغطى | `headers.frame.missing` `headers.xfo.invalid` `headers.csp.no-frame-ancestors` |  |
| WSTG-CLNT-10 | WebSockets | غير مغطى | — | الأداة مش بتفتح WebSocket. إضافته ممكنة، وموجودة على الخريطة. |
| WSTG-CLNT-11 | التراسل بين النوافذ (postMessage) | غير مغطى | — | بيحتاج تنفيذ جافاسكريبت ومراقبة الرسائل في المتصفح. |
| WSTG-CLNT-12 | تخزين المتصفح | غير مغطى | — | بيحتاج تنفيذ جافاسكريبت وقراءة localStorage و IndexedDB. |
| WSTG-CLNT-13 | تضمين السكربتات عبر المواقع | جزئي | `assets.sri.missing` | SRI بيمنع التضمين غير المتوقع. تحليل JSONP مش موجود. |
| WSTG-CLNT-14 | التبويب العكسي (reverse tabnabbing) | غير مغطى | — | بيحتاج تحليل خصائص rel في كل الروابط. إضافته سهلة ومكتوبة في الخريطة. |

### WSTG-APIT

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| WSTG-APIT-01 | استطلاع واجهات API | جزئي | `crawl` `discovery.path.found` | مسارات API الشائعة بتتفحص من القايمة، والزحف بيلاقي روابط. توثيق الـ API الكامل مش بيتجاب. |
| WSTG-APIT-02 | صلاحيات على مستوى الكائن (BOLA) | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| WSTG-APIT-03 | صلاحيات على مستوى الوظيفة (BFLA) | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |

### MIRSAD-EMAIL

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| MIRSAD-EMAIL-01 | SPF — مين مسموح له يبعت بريد باسم النطاق | مغطى | `email.spf.missing` `email.spf.permissive` `email.spf.multiple` `email.spf.no-all` `email.spf.too-many-lookups` `email.spf.parent-policy` `email.spf.platform-managed` |  |
| MIRSAD-EMAIL-02 | DMARC — السياسة لما SPF أو DKIM يفشل | مغطى | `email.dmarc.missing` `email.dmarc.policy-none` `email.dmarc.no-reporting` `email.dmarc.no-subdomain-policy` `email.dmarc.parent-policy` `email.dmarc.platform-managed` |  |
| MIRSAD-EMAIL-03 | DKIM — توقيع الرسائل الصادرة | جزئي | `email.dmarc.missing` | بيتأكد إن DKIM مش بيظهر في المحددات الشائعة، وده مش دليل على غيابه. اكتشاف المحدد الحقيقي محتاج مزوّد البريد أو ترويسة رسالة. |
| MIRSAD-EMAIL-04 | DNSSEC — توقيع ردود DNS | مغطى | `email.dnssec.missing` |  |
| MIRSAD-PORTS-01 | منافذ مفتوحة على الإنترنت | مغطى | `ports.open.high-risk` `ports.open.other` | اتصال TCP واحد لكل منفذ من قايمة قصيرة معلنة. مش بديل عن nmap، ومكتوب كده في التقرير. |

### MIRSAD-EXTRA

| البند | اللي بيتفحص | الحالة | الفحص | ملاحظة |
| --- | --- | --- | --- | --- |
| MIRSAD-EXTRA-01 | جرد النطاقات المرتبطة (مصادر سلبية) | مغطى | `related` | سجلات شهادات و DNS عام، من غير تخمين ومن غير اتصال بالنطاقات إلا بطلب صريح. |
| MIRSAD-EXTRA-02 | مطابقة ثغرات معروفة بالإصدار (CVE) | مغطى | `cve` | مكتبة مختارة مولّدة من NVD و CISA KEV. بتطابق بس لما الإصدار يتقري فعلاً. |

## بنود ASVS

خريطة على مستوى فصول ASVS 4.0.3، لأن كل بند فيها بيغطي مجموعة متطلبات. الفصل اللي بيتغطى جزئياً
مكتوب فيه المتطلبات اللي بتتفحص فعلاً.

| الفصل | الحالة | اللي بتغطيه الأداة | ملاحظة |
| --- | --- | --- | --- |
| V1 Architecture | جزئي | `related` `info.server-version` | الأداة بتشوف الطبقة الخارجية بس: بصمة، ونطاقات مرتبطة. التصميم الداخلي محتاج مراجعة كود. |
| V2 Authentication | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| V3 Session Management | جزئي | `cookies.secure.missing` `cookies.httponly.missing` `cookies.samesite.missing` `cookies.lifetime.long` | خصائص الكوكيز بس، من غير جلسة حقيقية. |
| V4 Access Control | خارج النطاق | — | محتاج جلسة مسجّلة أو حساب، والأداة مش بتسجّل دخول ولا بتنشئ حسابات. |
| V5 Validation, Sanitisation, Encoding | جزئي | `active.sqli.error` `active.sqli.boolean` | كشف حقن SQL بس، بتفويض صريح. XSS والحقن التاني خارج النطاق. |
| V6 Stored Cryptography | خارج النطاق | — | تشفير البيانات المخزّنة محتاج وصول لقاعدة البيانات أو للكود. |
| V7 Error Handling and Logging | جزئي | `info.verbose-error` | رسائل الخطأ الظاهرة للمستخدم. جودة اللوج نفسه مش ظاهرة من بره. |
| V8 Data Protection | جزئي | `cookies.secure.missing` `assets.mixed-content` `headers.referrer.unsafe` | حماية البيانات في النقل والكوكيز. تصنيف البيانات وحفظها مش ظاهر. |
| V9 Communication | مغطى | `tls.cert.untrusted` `tls.protocol.legacy` `tls.cipher.weak` `headers.hsts.missing` `headers.https.redirect-missing` `assets.mixed-content` |  |
| V10 Malicious Code | غير مغطى | — | كشف الكود الضار محتاج تحليل الملفات نفسها، مش طلبات HTTP. |
| V11 Business Logic | جزئي | `crawl` | خريطة أسئلة بس. الحكم محتاج إنسان. |
| V12 Files and Resources | جزئي | `paths.backup.exposed` `paths.git.exposed` `paths.env.exposed` `paths.sourcemap.exposed` | الملفات المكشوفة اللي ليها مسار معروف. رفع الملفات خارج النطاق. |
| V13 API and Web Service | جزئي | `cors.origin-reflected` `cors.origin-null` `cors.wildcard-credentials` | CORS ومسارات API شائعة. صلاحيات الـ API محتاجة حسابات. |
| V14 Configuration | مغطى | `headers.csp.missing` `headers.csp.meta-only` `headers.nosniff.missing` `headers.referrer.missing` `headers.permissions-policy.missing` `paths.debug.endpoint` `paths.directory-listing` `info.powered-by` |  |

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

1. ضيف البند في `docs/coverage.json` بالحالة والفحص اللي بيغطيه.
2. `npm run coverage` — بيتحقق ويكتب الملف ده.
3. لو الحالة "جزئي"، اكتب الجزء الناقص في `reason`. الجملة دي هي اللي بتفرق بين خريطة صادقة
   وقايمة تسويقية.
