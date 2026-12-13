# قوالب مِرصاد — Mirsad check templates

كل فحص في مِرصاد ملف. مش لازم تلمس الكود عشان تضيف فحص جديد: اكتب ملف JSON في
المجلد ده، وشغّل الأداة. المحرّك بيقرا كل الملفات، بيتحقق من كل واحد منها، وبعدين
بينفّذهم بنفس القواعد: مهلة، حد أقصى للحجم، احترام robots.txt، وحد أساس للمقارنة.

Every check is a file. You do not need to touch the engine to add one.

## الشكل — Format

```json
{
  "id": "template.example",
  "title": "عنوان الفحص بالعربي",
  "category": "paths",
  "severity": "medium",
  "request": { "method": "GET", "path": "/path/to/check", "maxBytes": 65536 },
  "match": {
    "status": [200],
    "contentTypeContains": ["json"],
    "bodyContains": ["\"key\""],
    "bodyNotContains": ["<html"]
  },
  "explain": "يعني إيه المشكلة، بكلام بسيط لصاحب الموقع.",
  "risk": "الخطر الحقيقي لو حد استغلها.",
  "fix": { "nginx": "add_header ...", "apache": "...", "app": "..." },
  "verify": "إزاي صاحب الموقع يتأكد إن الحل اشتغل.",
  "references": ["https://example.com/docs"]
}
```

## القواعد — Rules the engine enforces

- **id** لازم يبدأ بـ `template.` ويكون فريد. القوالب اللي في المستودع بتستخدم أسماء واضحة،
  ولو حبيت تنشر قالبك الخاص ابدأه بـ `template.<اسمك>.` عشان ميتعارضش.
- **path** لازم يبدأ بـ `/`، وممنوع `..`، وممنوع يكون رابط كامل. المحرّك بيركّبه على النطاق
  اللي المستخدم حدده بس. القالب مش قادر يوجّه الفحص لدومين تاني.
- **severity** واحدة من: `critical`, `high`, `medium`, `low`, `info`.
- **method** `GET` أو `HEAD` بس.
- **bodyContains** و **bodyNotContains** نصوص عادية (مش تعابير نمطية). ده مقصود:
  القوالب بتيجي من ناس مش معانا، وتعابير نمطية من مصدر خارجي معناها احتمال تعليق
  الأداة (ReDoS). النص العادي بيكفي لتوقيع ملف مكشوف.
- كل الشروط في `match` بتتحقق مع بعض (AND). لو أي شرط مش متحقق، مفيش نتيجة.
- **explain** لازم 20 حرف على الأقل. الفحص اللي مش عارف يشرح نفسه مش هيفيد صاحبه.

## إضافة قالب — Adding one

```bash
cp templates/package-json.json templates/my-check.json
# عدّل الملف
node bin/mirsad.js checks          # شوف إنه ظهر في القايمة
node bin/mirsad.js scan https://example.com --only paths
```

## اللي مش مسموح — Out of scope

قوالب بتعمل POST أو PUT، أو بتجرّب كلمات مرور، أو بتبعت حقن، أو بتقرا أكثر من 128 كيلوبايت،
أو بتطلب مسار من دومين تاني — كلها مرفوضة. مِرصاد أداة قراءة فقط، والقوالب ملزمة بالحد ده.
