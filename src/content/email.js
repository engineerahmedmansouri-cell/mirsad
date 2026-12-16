// Email and domain posture findings.

export const emailContent = {
  'email.spf.platform-managed': {
    title: 'SPF مش من حقك على نطاق {{platform}}',
    severity: 'info',
    category: 'email',
    explain:
      'الموقع ده على نطاق فرعي من {{platform}}، والنطاق ده مش ملكك: السجلات بتاعت {{platform}} نفسها، ومفيش طريقة تنشر عليها سجل TXT خاص بك. عشان كده مفيش SPF، وده مش إهمال منك ولا حاجة تقدر تصلحها من هنا.',
    risk: 'مفيش خطر على الموقع نفسه. الخطر الوحيد لو حد بيبعت بريد باسم النطاق ده، وساعتها اللي بيحمله هو سجلات {{platform}} مش سجلاتك.',
    fix: {
      app: 'لو محتاج تبعت بريد موثوق: اشتري دومين خاص بك، اربط الموقع عليه، وبعدها ضيف SPF و DMARC على الدومين بتاعك. لحد ساعتها، ابعت البريد من مزوّد (Gmail أو Zoho) ومتستخدمش اسم {{platform}} في عنوان المرسل.'
    },
    verify: 'dig TXT ' + 'موقعك' + ' +short — لو رجع فاضي، ده طبيعي على {{platform}}. التأكيد الحقيقي بيبقى على الدومين بتاعك بعد ما تربطه.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7208']
  },
  'email.dmarc.platform-managed': {
    title: 'DMARC مش من حقك على نطاق {{platform}}',
    severity: 'info',
    category: 'email',
    explain:
      'DMARC بيتكتب على _dmarc.النطاق، والنطاق هنا بتاع {{platform}} مش بتاعك، فمفيش سجل ومفيش طريقة تضيفه. الأداة بتقولك الحقيقة بدل ما تسجّل "سجل ناقص" على حاجة خارج سيطرتك.',
    risk: 'مفيش خطر على الموقع. التزوير باسم النطاق ده مسؤولية {{platform}}، مش مسؤوليتك.',
    fix: {
      app: 'نفس الحل: دومين خاص بك، وبعدها سجل _dmarc عليه بـ p=reject و rua لعنوانك. قبل كده متستخدمش اسم {{platform}} كعنوان مرسل في أي بريد.'
    },
    verify: 'dig TXT _dmarc.' + 'موقعك' + ' +short — فاضي على {{platform}}، وده متوقع. بعد ربط الدومين بتاعك، نفس الأمر لازم يرجع سجل DMARC.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7489']
  },
  'email.spf.parent-policy': {
    title: 'SPF مش على النطاق الفرعي، لكن موجود على {{parent}}',
    severity: 'info',
    category: 'email',
    explain:
      'النطاق ده نطاق فرعي تحت {{parent}}، ومفيش عليه سجل SPF خاص بيه. النطاق الأعلى فيه سجل، لكن SPF مش بيورّث تلقائياً: كل نطاق فرعي بيحتاج سجله أو include للنطاق الأعلى.',
    risk: 'لو النطاق ده مش بيبعت بريد (الحالة الغالبة للمواقع على استضافة مشتركة)، مفيش خطر. الخطر بيبدأ بس لو حد بيبعت بريد منه.',
    fix: {
      app: 'لو النطاق مش بيبعت بريد: مفيش حاجة تعملها. لو بيبعت: ضيف سجل TXT عليه v=spf1 include:<النطاق الأعلى> -all، أو استخدم صاحب النطاق الأعلى.'
    },
    verify: 'dig TXT ' + 'موقعك' + ' +short | grep spf1 — لو ظهر سجل، تمام. لو لأ، تأكد إن البريد مش بيتبعت من النطاق ده أصلاً.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7208']
  },
  'email.dmarc.parent-policy': {
    title: 'DMARC مش على النطاق الفرعي، لكن موجود على {{parent}}',
    severity: 'info',
    category: 'email',
    explain:
      'النطاق ده فرعي تحت {{parent}}. DMARC بيتقرا من النطاق نفسه أولاً، وبعدين من النطاق التنظيمي الأعلى. لو النطاق الأعلى عنده p=reject، فالتزوير باسم النطاق الفرعي بيتغطى جزئياً.',
    risk: 'مفيش خطر مباشر. بس سياسة النطاق الأعلى مش بالضرورة مطبقة على الفرع بنفس الشدة، والتقارير مش هتوصلك.',
    fix: {
      app: 'لو النطاق مش بيبعت بريد: مفيش حاجة تعملها. لو بيبعت: ضيف سجل _dmarc على النطاق الفرعي بسياسة p=reject و rua لعنوانك.'
    },
    verify: 'dig TXT _dmarc.' + 'موقعك' + ' +short. لو رجع فاضي، شوف سياسة النطاق الأعلى: dig TXT _dmarc.' + '{{parent}}',
    references: ['https://datatracker.ietf.org/doc/html/rfc7489#section-6.6.3']
  },
  'email.spf.missing': {
    title: 'لا يوجد سجل SPF',
    severity: 'medium',
    category: 'email',
    explain:
      'SPF هو سجل DNS بيقول للسيرفرات: مين مسموح له يبعت بريد باسم النطاق ده. مفيش سجل، يبقى مفيش قايمة.',
    risk: 'أي حد يقدر يبعت إيميلات باسم نطاقك، والرسايل بتوصل عادي لأن مفيش حاجة تمنعها. ده بيضر سمعتك وبيفتح باب التصيّد على عملائك.',
    fix: {
      app: 'ضيف سجل TXT على النطاق نفسه:\nv=spf1 include:_spf.google.com ~all\nبدّل include بمزوّد البريد اللي بتستخدمه (Outlook أو Zoho أو غيره)، ومتعديش 10 عمليات include.',
      cloudflare: 'DNS ثم Add record: Type=TXT، Name=@، Content=v=spf1 include:_spf.google.com ~all'
    },
    verify: 'شغّل: dig TXT موقعك +short | grep spf1 — لازم يطلع السجل. أو استخدم أداة MXToolbox SPF Check.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7208']
  },
  'email.spf.permissive': {
    title: 'SPF مفتوح للجميع ({{mechanism}})',
    severity: 'high',
    category: 'email',
    explain:
      'السجل بينتهي بـ {{mechanism}}، وده معناه: أي سيرفر في الدنيا مسموح له يبعت باسم نطاقك. SPF موجود شكلاً وبس.',
    risk: 'التصيّد باسم نطاقك بيمشي، وأي حد يقدر يزوّر بريد باسمك من غير ما يتحسب في فلتر.',
    fix: {
      app: 'بدّل الجزء الأخير بـ -all (رفض كامل) أو ~all (رفض مبدئي):\nv=spf1 include:_spf.google.com -all\nابدأ بـ ~all أسبوع واتأكد إن كل بريدك بيعدّي، وبعدها حوّلها -all.',
      cloudflare: 'عدّل سجل TXT الموجود. متعملش سجل SPF تاني — سجلين SPF معناهم خطأ، والفلترات بترفضهم الاتنين.'
    },
    verify: 'بعد التعديل ابعت إيميل تجريبي لحساب Gmail وشوف Authentication-Results: spf=pass. وبعدها جرّب تبعت من سيرفر مش مصرح: لازم spf=fail.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7208#section-5']
  },
  'email.spf.multiple': {
    title: 'أكثر من سجل SPF ({{count}})',
    severity: 'medium',
    category: 'email',
    explain: 'فيه {{count}} سجلات SPF على نفس النطاق. المعيار بيسمح بواحد بس، والفلترات بترفض النطاق كله لما تلاقي أكتر من واحد.',
    risk: 'البريد بتاعك بيتحسب فاشل في SPF حتى لو واحد من السجلات صح. النتيجة: رسايلك بتقع في السبام.',
    fix: {
      app: 'اختار سجل واحد، ودمج المحتوى المفيد من الباقي جواه في include واحد، وامسح الباقي. راجع كل سجل مع مزوّد البريد بتاعك قبل الحذف.'
    },
    verify: 'dig TXT موقعك +short | grep spf1 لازم يطلع سطر واحد بس. وبعدها ابعت إيميل تجريبي واتأكد spf=pass.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7208#section-3.2']
  },
  'email.spf.no-all': {
    title: 'SPF بدون ميكانيزم all',
    severity: 'low',
    category: 'email',
    explain: 'السجل موجود لكنه مش بينتهي بـ all، يعني مش بيقول صراحةً رأيه في السيرفرات اللي مش في القايمة.',
    risk: 'السلوك بيبقى حسب إعداد المتلقي، وممكن يتحسب Neutral بدل Fail.',
    fix: {
      app: 'ضيف -all أو ~all في آخر السجل. ~all أأمن كبداية لأنها مش بترفض بريد صحيح بالكامل.'
    },
    verify: 'dig TXT موقعك +short | grep spf1 لازم ينتهي بـ all.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7208']
  },
  'email.spf.too-many-lookups': {
    title: 'SPF فيه عمليات DNS كثيرة ({{count}})',
    severity: 'low',
    category: 'email',
    explain:
      'SPF بيسمح بـ 10 عمليات DNS كحد أقصى (include و a و mx و exists و redirect). السجل ده فيه {{count}} على الأقل، والعدد الفعلي بيزيد لأن كل include بيجيب اللي جواه.',
    risk: 'لو عدّيت الحد، الفلتر بيرجّع permerror، وده معناه إن SPF كأنه مش موجود.',
    fix: {
      app: 'قلل عدد الـ include: ادمج المزوّدين، واستخدم ip4/IPv6 مباشرة للأجهزة الثابتة، وشيل المزوّدين اللي مش بتستخدمهم.'
    },
    verify: 'شغّل SPF Check من MXToolbox: بيقولك عدد العمليات الفعلي وهل عدّيت الـ 10.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4']
  },
  'email.dmarc.missing': {
    title: 'لا يوجد سجل DMARC',
    severity: 'high',
    category: 'email',
    explain:
      'DMARC هو اللي بيقول للمتلقي: لو الرسالة فشلت في SPF أو DKIM، اعمل إيه — ورميها، أو حطها في السبام، أو سيبها. من غيره، الفشل بيعدّي.',
    risk: 'التصيّد باسم نطاقك بيوصل للصندوق. وأغلب الشركات الكبيرة بتفلتر النطاقات اللي ملهاش DMARC أشد فلتير.',
    fix: {
      app: 'ضيف سجل TXT على _dmarc.موقعك:\nv=DMARC1; p=none; rua=mailto:dmarc@موقعك; fo=1\nابدأ بـ p=none شهر، واقرا التقارير، وبعدها p=quarantine وبعدها p=reject.',
      cloudflare: 'DNS ثم Add record: Type=TXT، Name=_dmarc، Content=v=DMARC1; p=none; rua=mailto:dmarc@موقعك'
    },
    verify: 'dig TXT _dmarc.موقعك +short لازم يرجّع السجل. وبعد كام يوم من التقارير، Gmail هيعرض dmarc=pass في الرسايل اللي بتبعتها.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7489']
  },
  'email.dmarc.policy-none': {
    title: 'DMARC في وضع المراقبة فقط (p=none)',
    severity: 'medium',
    category: 'email',
    explain: 'p=none معناها: خد التقارير وبلّغني، لكن متعملش حاجة بالرسالة الفاشلة. المرحلة الأولى بس، مش الحماية النهائية.',
    risk: 'التزوير باسم نطاقك لسه بيوصل. DMARC موجود على الورق وبيحمي صفر.',
    fix: {
      app: 'بعد ما تتأكد إن كل بريدك الشرعي بيعدّي (شهر كفاية): بدّل p=none بـ p=quarantine، وبعدها p=reject. ضيف pct=25 لو عايز تدرّج أبطأ.',
      cloudflare: 'عدّل قيمة السجل من p=none إلى p=quarantine مع الحفاظ على rua.'
    },
    verify: 'dig TXT _dmarc.موقعك +short لازم يظهر p=quarantine أو p=reject. وراقب تقارير rua أول أسبوع بعد التغيير.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7489#section-6.3']
  },
  'email.dmarc.no-reporting': {
    title: 'DMARC بدون عنوان تقارير (rua)',
    severity: 'low',
    category: 'email',
    explain: 'مفيش rua، يبقى مش هيوصلك تقرير عن مين بيبعت باسم نطاقك من فين. هتغيّر السياسة على العمى.',
    risk: 'مش هتعرف إن فيه تزوير شغال باسمك، ولا هتعرف لو بريد شرعي هيتوقف لما تشدّد السياسة.',
    fix: {
      app: 'ضيف rua=mailto:dmarc@موقعك للسجل. استخدم صندوق بريد مخصص، لأن التقارير بتيجي XML كثيرة يومياً.'
    },
    verify: 'بعد 24-48 ساعة، اتأكد إن فيه تقارير XML واصلة على الصندوق ده.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7489#section-6.2']
  },
  'email.dmarc.no-subdomain-policy': {
    title: 'DMARC بدون سياسة للنطاقات الفرعية (sp)',
    severity: 'low',
    category: 'email',
    explain:
      'السياسة p= بتتحكم في النطاق الرئيسي، وsp= للنطاقات الفرعية. من غير sp، النطاقات الفرعية بتاخد نفس السياسة، وأحياناً ده مش اللي انت عايزه.',
    risk: 'نطاق فرعي زي mail.موقعك أو dev.موقعك بيبقى بنفس الشدة، وممكن يقطع بريد شرعي أو يسيب فرع مفتوح.',
    fix: {
      app: 'ضيف sp=reject (أو sp=quarantine) للسجل لو مش بتستخدم النطاقات الفرعية في البريد.'
    },
    verify: 'dig TXT _dmarc.موقعك +short لازم يظهر sp=. واختبر نطاق فرعي مش مستخدم في البريد: لازم يترفض.',
    references: ['https://datatracker.ietf.org/doc/html/rfc7489#section-6.3']
  },
  'email.dnssec.missing': {
    title: 'DNSSEC غير مفعّل',
    severity: 'info',
    category: 'email',
    explain:
      'ردود DNS للنطاق مش موقعة. DNSSEC بيمنع تزوير ردود DNS، وهو اللي بيعتمد عليه DMARC لوحده في حالة spoofing كامل.',
    risk: 'هجوم DNS cache poisoning بيبقى ممكن، ومهاجم يقدر يوجّه بريدك أو موقعك لمكان تاني على مستوى الـ DNS.',
    fix: {
      cloudflare: 'DNS ثم Settings ثم DNSSEC: فعّلها، وخد الـ DS record وحطه عند مسجّل النطاق. الخطوتين لازم يتموا مع بعض.',
      app: 'لو مش على Cloudflare: فعّل DNSSEC من لوحة مسجّل النطاق، وبعدها ضيف DS record عند المسجّل نفسه.'
    },
    verify: 'شغّل: dig +dnssec موقعك | grep -i "flags:.*ad" — وجود ad معناه موقّع وصحيح. أو استخدم DNSViz.',
    references: ['https://dnsviz.net/']
  }
};
