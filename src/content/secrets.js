// Findings for secrets shipped to the browser.
//
// Every one of these tells the owner the same first thing: rotate the key. A
// leaked secret is not fixed by hiding it; it is fixed by replacing it.

export const secretsContent = {
  'secrets.aws.access-key': {
    title: 'مفتاح AWS ظاهر في ملف جافاسكريبت',
    severity: 'critical',
    category: 'secrets',
    explain:
      'لقينا AWS Access Key ID ({{masked}}) في ملف بيوصلك للمتصفح. المفتاح ده معرّف لحساب AWS، ولو معاه المفتاح السري بيبقى الحساب مفتوح.',
    risk: 'إنشاء سيرفرات للتعدين، قراءة أو حذف ملفات S3، وفاتورة بالآلاف في ساعات. ده أشهر سيناريو فاتورة مفاجئة.',
    fix: {
      app: '١. اقفل المفتاح فوراً من AWS IAM (Deactivate). ٢. اعمل مفتاح جديد. ٣. شيل أي كود AWS من الواجهة، وخلي النداءات من السيرفر بس عبر API خاص بك.'
    },
    verify: 'بعد تدوير المفتاح: ابحث في الملفات المرفوعة عن AKIA مرة تانية، وشوف AWS CloudTrail لأي استخدام مش معروف في الفترة اللي فاتت.',
    references: ['https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html']
  },
  'secrets.openai.key': {
    title: 'مفتاح OpenAI ظاهر في ملف جافاسكريبت',
    severity: 'critical',
    category: 'secrets',
    explain: 'مفتاح OpenAI ({{masked}}) موجود في كود بيوصل للمتصفح. أي حد يفتح الموقع يقدر ياخده ويستخدمه.',
    risk: 'استهلاك رصيدك بالكامل في دقائق، وأحياناً حظر الحساب بسبب استخدام مخالف.',
    fix: {
      app: '١. امسح المفتاح من platform.openai.com. ٢. اعمل مفتاح جديد على السيرفر بس. ٣. أي نداء للموديل يبقى من API بتاعك، مش من المتصفح.'
    },
    verify: 'بعد التدوير: ابحث عن "sk-" في كل ملفات JS المرفوعة، واتأكد إن النداءات بقت من دومينك للسيرفر بتاعك.',
    references: ['https://platform.openai.com/docs/api-reference/authentication']
  },
  'secrets.anthropic.key': {
    title: 'مفتاح Anthropic ظاهر في ملف جافاسكريبت',
    severity: 'critical',
    category: 'secrets',
    explain: 'مفتاح Anthropic ({{masked}}) في كود الواجهة. أي زائر يقدر يستخدمه.',
    risk: 'استهلاك الرصيد، وطلبات باسم حسابك.',
    fix: {
      app: '١. امسح المفتاح من console.anthropic.com. ٢. اعمل مفتاح جديد للسيرفر. ٣. المتصفح ميشوفش أي مفتاح؛ النداء يعدي على API بتاعك.'
    },
    verify: 'ابحث عن sk-ant في الملفات المرفوعة، واتأكد إن مفيش أي طلب مباشر من المتصفح لـ api.anthropic.com.',
    references: ['https://docs.anthropic.com/en/api/getting-started']
  },
  'secrets.stripe.secret-key': {
    title: 'مفتاح Stripe السري ظاهر في ملف جافاسكريبت',
    severity: 'critical',
    category: 'secrets',
    explain:
      'ده مفتاح sk_live ({{masked}}). المفتاح ده بيعمل أي حاجة في حساب Stripe: قراءة المدفوعات، عمل استرداد، إنشاء روابط دفع.',
    risk: 'سحب أموال أو عمل استردادات وهمية، وقراءة بيانات العملاء. ده أخطر مفتاح في متجر.',
    fix: {
      app: '١. Roll المفتاح فوراً من Stripe Dashboard ثم Developers ثم API keys. ٢. في الواجهة استخدم المفتاح العام pk_ بس. ٣. أي عملية سيرفر تستخدم المفتاح السري من متغير بيئة.'
    },
    verify: 'افتح Stripe ثم Developers ثم API keys واتأكد إن المفتاح القديم بقى Revoked، وراجع Payments لأي حركة مش معروفة.',
    references: ['https://stripe.com/docs/keys']
  },
  'secrets.stripe.publishable': {
    title: 'مفتاح Stripe العام في الكود (عادةً طبيعي)',
    severity: 'info',
    category: 'secrets',
    explain:
      'ده المفتاح pk_live ({{masked}})، وهو مصمم إنه يبقى في المتصفح. وجوده مش مشكلة في حد ذاته.',
    risk: 'لا شيء مباشر. بس اتأكد إنه pk_ مش sk_، ولو فيه أي شك راجع المفاتيح كلها.',
    fix: {
      app: 'مفيش حاجة تعملها لو المفتاح pk_. تأكد بس إنه مقفول على الدومين بتاعك من Stripe ثم Settings ثم Payment method domains.'
    },
    verify: 'Stripe ثم Developers ثم API keys: pk_live موجود ومش سري، وsk_live مش موجود في أي ملف منزّل للمتصفح.',
    references: ['https://stripe.com/docs/keys']
  },
  'secrets.supabase.publishable': {
    title: 'مفتاح Supabase عام في الكود (طبيعي)',
    severity: 'info',
    category: 'secrets',
    explain:
      'المفتاح ({{masked}}) من نوع sb_publishable، وده مفتاح مصمم إنه يبقى في المتصفح. وجوده مش تسريب.',
    risk: 'مفيش خطر من المفتاح نفسه. الخطر الحقيقي لو سياسات RLS مش مفعّلة على الجداول، لأن المفتاح العام بيقرا اللي السياسات بتسمح بيه.',
    fix: {
      app: 'سيب المفتاح العام في الواجهة، وتأكد إن RLS مفعّلة على كل جدول: من Supabase ثم Authentication ثم Policies. ولو عندك جدول مفيهوش سياسة، اقفله.'
    },
    verify: 'من المتصفح بمفتاح anon، جرّب تقرا جدول حساس: لازم يرجّع صفر صفوف. ولو رجّع بيانات، يبقى RLS مش مفعّلة.',
    references: ['https://supabase.com/docs/guides/api/api-keys']
  },
  'secrets.supabase.service-role': {
    title: 'مفتاح Supabase بدور service_role ظاهر',
    severity: 'critical',
    category: 'secrets',
    explain:
      'ده توكن JWT جواه role=service_role ({{masked}}). المفتاح ده بيتخطى سياسات RLS كلها، يعني بيدخل ويعدّل أي جدول.',
    risk: 'قراءة أو حذف أو تعديل كل بيانات المشروع. مفيش أي حماية على مستوى الصفوف بتوقف المفتاح ده.',
    fix: {
      app: '١. من Supabase Dashboard ثم Settings ثم API، اعمل rotate للـ JWT secret. ٢. المفتاح ده يبقى على السيرفر بس (Edge Function أو API بتاعك). ٣. الواجهة تستخدم anon key مع RLS مفعّلة.'
    },
    verify: 'بعد التدوير: ابحث في ملفات JS عن eyJ واتأكد إن مفيش service_role. واختبر RLS: طلب من المتصفح بـ anon key لازم يرجّع صفر صفوف للجداول الحساسة.',
    references: ['https://supabase.com/docs/guides/api/api-keys']
  },
  'secrets.supabase.secret-key': {
    title: 'مفتاح Supabase السري (sb_secret_) ظاهر',
    severity: 'critical',
    category: 'secrets',
    explain: 'مفتاح sb_secret_ ({{masked}}) هو البديل الجديد لمفتاح service_role، وبنفس الصلاحيات الكاملة.',
    risk: 'نفس خطر service_role: وصول كامل للبيانات بدون RLS.',
    fix: {
      app: '١. امسح المفتاح من Supabase ثم Settings ثم API keys. ٢. اعمل واحد جديد وخليه في متغيرات بيئة على السيرفر. ٣. الواجهة تستخدم sb_publishable_ بس.'
    },
    verify: 'ابحث عن sb_secret في الملفات المرفوعة: صفر نتائج. واتأكد إن الطلبات من المتصفح بتستخدم المفتاح العام.',
    references: ['https://supabase.com/docs/guides/api/api-keys']
  },
  'secrets.github.token': {
    title: 'توكن GitHub ظاهر في ملف جافاسكريبت',
    severity: 'critical',
    category: 'secrets',
    explain: 'توكن GitHub ({{masked}}) بيوصل للمتصفح. أي حد ياخده بيقدر يعمل اللي التوكن بيسمح بيه في حسابك.',
    risk: 'قراءة الكود الخاص، تعديله، أو حذف مستودعات. ولو التوكن بصلاحية packages، ممكن نشر نسخة ضارة باسمك.',
    fix: {
      app: '١. امسح التوكن من GitHub ثم Settings ثم Developer settings ثم Tokens. ٢. اعمل واحد جديد بأقل صلاحيات. ٣. أي طلب لـ GitHub يبقى من السيرفر.'
    },
    verify: 'GitHub ثم Settings ثم Sessions وTokens: التوكن القديم مش موجود. وراجع Security log لأي نشاط غريب.',
    references: ['https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens']
  },
  'secrets.slack.token': {
    title: 'توكن Slack ظاهر في ملف جافاسكريبت',
    severity: 'critical',
    category: 'secrets',
    explain: 'توكن Slack ({{masked}}) بيوصل للمتصفح، ومعناه وصول لمساحة العمل أو للبوت.',
    risk: 'قراءة الرسائل، النشر باسم البوت، وإرسال رسائل لعملاء أو فريق العمل.',
    fix: {
      app: '١. Revoke التوكن من api.slack.com/apps ثم OAuth & Permissions. ٢. اعمل توكن جديد للسيرفر. ٣. المتصفح يتكلم مع API بتاعك، مش مع Slack مباشرة.'
    },
    verify: 'في Slack ثم Settings ثم Apps: التوكن القديم ملغي. وراجع سجل الرسائل لأي رسالة مش معروفة.',
    references: ['https://api.slack.com/authentication/best-practices']
  },
  'secrets.google.api-key': {
    title: 'مفتاح Google API في كود الواجهة',
    severity: 'low',
    category: 'secrets',
    explain:
      'مفتاح Google API ({{masked}}) ظاهر. مفاتيح الخرائط و Firebase بتتحط في الواجهة عادةً، فوجودها طبيعي — المشكلة بس لو المفتاح مش مقفول على الدومين.',
    risk: 'لو المفتاح مش مقفول، حد يستخدمه من موقعه ويستهلك حصتك أو فاتورتك.',
    fix: {
      app: 'Google Cloud Console ثم APIs & Services ثم Credentials ثم المفتاح: HTTP referrers، وحدد دوميناتك بس. وحدد الـ APIs المسموحة للمفتاح.'
    },
    verify: 'من دومين تاني، جرّب استخدام المفتاح في طلب: لازم يرجّع REQUEST_DENIED أو 403.',
    references: ['https://cloud.google.com/docs/authentication/api-keys']
  },
  'secrets.private-key': {
    title: 'مفتاح خاص (private key) ظاهر في ملف',
    severity: 'critical',
    category: 'secrets',
    explain: 'فيه مفتاح خاص مشفّر ({{masked}}) في ملف بيوصلك للمتصفح. المفتاح ده بيستخدم في التوقيع أو فك التشفير.',
    risk: 'انتحال هوية السيرفر أو الخدمة، وفك تشفير أي شيء موقّع بالمفتاح ده.',
    fix: {
      app: '١. اعتبر المفتاح مسروب: اعمل مفتاح جديد وسجّل القديم كملغي عند الجهة اللي بتتحقق منه. ٢. حط المفتاح الجديد على السيرفر فقط بصلاحيات 600.'
    },
    verify: 'ابحث في كل الملفات المرفوعة عن BEGIN PRIVATE KEY: لازم يطلع صفر نتائج. واتأكد إن المفتاح الجديد شغال من السيرفر.',
    references: ['https://www.ssh.com/academy/ssh/public-key-authentication']
  },
};
