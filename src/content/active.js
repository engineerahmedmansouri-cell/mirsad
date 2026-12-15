// Findings from the active module.
//
// The wording here matters more than anywhere else in the tool. A boolean
// difference is a signal, not a proof: caching, personalisation, ads and
// randomised tokens all move a page between two requests. Every entry below
// says "needs confirmation" and says how to confirm it.

export const activeContent = {
  'active.sqli.error': {
    title: 'احتمال حقن SQL — خطأ قاعدة بيانات ظهر بعد علامة تنصيص',
    severity: 'critical',
    category: 'active',
    explain:
      "المعامل {{parameter}} اتبعتله علامة تنصيص واحدة (') فردّ الموقع بخطأ من قاعدة البيانات ({{signature}}) مكانش موجود في الرد الطبيعي. ده يعني إن القيمة دي بتوصل لاستعلام SQL من غير معالجة.",
    risk: 'لو اتأكد، المهاجم يقدر يقرا جداول تانية (أسماء مستخدمين وكلمات مرور)، وفي حالات أسوأ يكتب أو يمسح. ده أخطر نوع ثغرات في تطبيقات الويب.',
    fix: {
      app: 'استخدم استعلامات معلمة (prepared statements) في كل مكان:\n// Node/Postgres\nawait db.query("SELECT * FROM items WHERE id = $1", [id]);\n// PHP\n$stmt = $pdo->prepare("SELECT * FROM items WHERE id = ?");\n$stmt->execute([$id]);\n\nوامنع عرض أخطاء قاعدة البيانات للمستخدم، وخلي صلاحيات حساب قاعدة البيانات أقل ما يمكن.',
      nginx: 'كطبقة مؤقتة: اعرض صفحة خطأ عامة بدل أخطاء التطبيق.\nerror_page 500 502 503 504 /50x.html;'
    },
    verify: 'بعد إصلاح الكود، أعد الفحص النشط على نفس المعامل: لازم مفيش خطأ جديد. وبعدها جرّب يدوياً إدخال علامة تنصيص في نفس الحقل واتأكد إن الصفحة بترجّع نفس الشكل.',
    references: ['https://owasp.org/www-community/attacks/SQL_Injection', 'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html']
  },
  'active.sqli.boolean': {
    title: 'احتمال حقن SQL — الرد بيتغير بين شرط صحيح وشرط خاطئ',
    severity: 'high',
    category: 'active',
    explain:
      'المعامل {{parameter}} اتبعتله شرطين: واحد صحيح (AND 1=1) وواحد خاطئ (AND 1=2). الرد مع الشرط الصحيح طابق الصفحة الأصلية، والرد مع الشرط الخاطئ اختلف عنها بشكل واضح. ده نمط معروف للحقن الأعمى المبني على المنطق.',
    risk: 'لو اتأكد، المهاجم يقدر يسأل قاعدة البيانات سؤال ورا سؤال ويستخرج البيانات من فرق الردود، من غير ما يشوف أي خطأ.',
    fix: {
      app: 'نفس الحل: استعلامات معلمة، وتحقق من نوع المدخل (لو المفروض رقم، ارفض أي حاجة مش رقم).\nconst id = Number(req.query.id);\nif (!Number.isInteger(id)) return res.status(400).end();',
      nginx: 'مفيش إصلاح على مستوى nginx. الحل في التطبيق.'
    },
    verify: 'أعد الفحص النشط بعد الإصلاح: الشرطين لازم يرجّعوا نفس الصفحة. ولو الصفحة بتتغير عشوائياً (إعلانات، توكن)، جرّب كذا مرة قبل ما تحكم.',
    references: ['https://owasp.org/www-community/attacks/Blind_SQL_Injection']
  },
  'active.summary': {
    title: 'ملخص الفحص النشط',
    severity: 'info',
    category: 'active',
    explain:
      'الفحص النشط اشتغل على {{parameters}} معامل. ده فحص كشف فقط: علامة تنصيص، وشرطين منطقيين. مفيش استخراج بيانات، ولا أوامر مكدسة، ولا محاولة تعديل.',
    risk: 'مفيش خطر من الفحص نفسه. الخطر إن نتيجة "سلبية" تتحسب ضمان — الفحص ده مش شامل، والنوع الأعمى الزمني مش مغطى.',
    fix: {
      app: 'لو عندك وقت، الفحص اليدوي بـ sqlmap على بيئة تجريبية (مش الإنتاج) بيدي تغطية أوسع. ولو الموقع كبير، اتعامل مع أي معامل بيوصل لقاعدة بيانات كأنه غير موثوق.'
    },
    verify: 'راجع قسم نطاق الفحص في التقرير: بيقول بالظبط إيه اللي اتفحص وإيه اللي لأ.',
    references: ['https://owasp.org/www-project-web-security-testing-guide/']
  }
};
