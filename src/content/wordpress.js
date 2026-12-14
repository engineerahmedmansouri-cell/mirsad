// WordPress findings.

export const wordpressContent = {
  'wp.user-enumeration.json': {
    title: 'أسماء المستخدمين مكشوفة من REST API ({{count}} مستخدم)',
    severity: 'medium',
    category: 'wordpress',
    explain:
      'مسار /wp-json/wp/v2/users بيرجّع قايمة المستخدمين بأسمائهم المستعارة وأسماء العرض. ده سلوك افتراضي في WordPress، مش ثغرة في الكود.',
    risk: 'أسماء المستخدمين نص هجوم جاهز: محاولات تخمين كلمة المرور بتبقى على اسم معروف بدل تخمين الاسم كمان. ومع XML-RPC بتبقى أسرع.',
    fix: {
      app: 'أغلق المسار لغير المسجلين، بإضافة صغيرة أو بإعداد على السيرفر:\n// functions.php\nadd_filter("rest_endpoints", function ($endpoints) {\n  if (!is_user_logged_in()) {\n    unset($endpoints["/wp/v2/users"]);\n    unset($endpoints["/wp/v2/users/(?P<id>[\\d]+)"]);\n  }\n  return $endpoints;\n});',
      nginx: 'location ~ ^/wp-json/wp/v2/users {\n  return 403;\n}'
    },
    verify: 'افتح /wp-json/wp/v2/users وانت مش مسجل: لازم يرجّع 401 أو 403، مش قايمة.',
    references: ['https://developer.wordpress.org/rest-api/reference/users/']
  },
  'wp.user-enumeration.author': {
    title: 'أسماء المستخدمين مكشوفة من رابط الكاتب',
    severity: 'medium',
    category: 'wordpress',
    explain: 'الرابط /?author=1 بيحوّل لصفحة أرشيف الكاتب، والرابط النهائي فيه اسم المستخدم الحقيقي.',
    risk: 'نفس خطر REST API: اسم مستخدم معروف بيقلل مساحة تخمين كلمة المرور لصفر تقريباً في الاتجاه ده.',
    fix: {
      app: 'امنع التحويل ده في functions.php:\nadd_action("template_redirect", function () {\n  if (is_author() && !is_user_logged_in()) {\n    wp_safe_redirect(home_url(), 301);\n    exit;\n  }\n});',
      nginx: 'if ($arg_author ~ "^\\d+$") {\n  return 301 /;\n}'
    },
    verify: 'افتح /?author=1: لازم يوديك للصفحة الرئيسية أو 404، مش /author/اسم.',
    references: ['https://developer.wordpress.org/reference/functions/is_author/']
  },
  'wp.readme.exposed': {
    title: 'ملف readme.html مكشوف',
    severity: 'low',
    category: 'wordpress',
    explain: 'ملف readme.html بييجي مع كل نسخة WordPress وبيعلن رقم الإصدار.',
    risk: 'بيوفر على المهاجم خطوة: بدل ما يخمّن إصدارك، بيقراه. ولو الإصدار قديم، بيدور على ثغرته على طول.',
    fix: {
      nginx: 'location = /readme.html {\n  deny all;\n  return 404;\n}',
      apache: '<Files "readme.html">\n  Require all denied\n</Files>',
      app: 'امسح الملف من جذر التثبيت. التحديث التلقائي بيرجّعه، فالأفضل تمنعه من السيرفر.'
    },
    verify: 'curl -s -o /dev/null -w "%{http_code}" https://موقعك/readme.html لازم يطلع 404.',
    references: ['https://wordpress.org/documentation/article/hardening-wordpress/']
  },
  'wp.xmlrpc.enabled': {
    title: 'XML-RPC مفتوح',
    severity: 'low',
    category: 'wordpress',
    explain:
      'ملف xmlrpc.php شغال. الخدمة دي قديمة، وبتستخدمها تطبيقات الجوال وأدوات النشر. مفيش فيها ثغرة بحد ذاتها.',
    risk: 'XML-RPC بيسمح بمحاولة واحدة فيها مئات كلمات المرور في طلب واحد، فبتسرّع تخمين كلمات المرور بكتير. وبيستخدم كمان في هجمات pingback.',
    fix: {
      nginx: 'location = /xmlrpc.php {\n  deny all;\n  return 403;\n}',
      apache: '<Files "xmlrpc.php">\n  Require all denied\n</Files>',
      app: 'لو مش بتستخدم تطبيق الجوال بتاع WordPress ولا أدوات نشر خارجية، اقفله. ولو محتاجه، اقفله لغير المسجلين.'
    },
    verify: 'curl -s https://موقعك/xmlrpc.php لازم يرجّع 403 أو 404، مش "XML-RPC server accepts POST requests only".',
    references: ['https://developer.wordpress.org/plugins/xml-rpc/']
  },
  'wp.rest-api.open': {
    title: 'REST API متاح للعامة',
    severity: 'info',
    category: 'wordpress',
    explain: 'مسار /wp-json/ شغال ومتاح للجميع. ده طبيعي في WordPress الحديث، ومطلوب لبعض القوالب والإضافات.',
    risk: 'مفيش خطر مباشر. الخطر في المسارات اللي جواه: قايمة المستخدمين، والمنشورات غير المنشورة لو الصلاحيات غلط.',
    fix: {
      app: 'سيب REST API شغال، بس راجع صلاحيات كل مسار. أي مسار بيرجّع بيانات مش المفروض تكون عامة، اقفله.'
    },
    verify: 'افتح /wp-json/ وشوف قايمة الـ routes، وراجع كل واحد بيرجّع بيانات حساسة.',
    references: ['https://developer.wordpress.org/rest-api/']
  },
  'wp.version.detected': {
    title: 'إصدار WordPress ظاهر ({{version}})',
    severity: 'info',
    category: 'wordpress',
    explain: 'إصدار WordPress مقروء من الصفحة أو من مسار أصول. ده معلومة متاحة لأي زائر.',
    risk: 'لو الإصدار قديم، أي حد بيعرف يدوّر على ثغرة معروفة له. القايمة بتتحول لمشكلة حقيقية لما الإصدار يبقى ورا التحديثات.',
    fix: {
      app: 'شغّل التحديث التلقائي للنسخ الفرعية والأمنية:\ndefine("WP_AUTO_UPDATE_CORE", "minor");\nوأخفِ إشارات الإصدار من القالب لو حابب.'
    },
    verify: 'لوحة التحكم ثم التحديثات: لازم مفيش تحديث متاح لـ WordPress نفسه.',
    references: ['https://wordpress.org/documentation/article/configuring-automatic-background-updates/']
  }
};
