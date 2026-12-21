# تقرير nuitka-decompiler 0.3.0 — جولة التكافؤ السلوكي

إكمال `main` وجسم الوحدة: هوية الـ globals والـ imports والتعيينات
وترتيب عبارات الوحدة وشرط `__main__`، مع عيّنتين جديدتين
(`behavior_cases` و`requests_cases` الختامية بطلب المستخدم) وقياس
تكافؤ بتشغيل فعلي. البيانات الكاملة في
[`measure-0.3.0.json`](measure-0.3.0.json)، وإثبات الأدوات المسماة في
[`tool-verification.md`](tool-verification.md) قسم جولة 0.3.0 وملفات
`artifacts/0.3.0-*`.

## وش تغيّر

- **هوية globals**: فكّ global accessor المضمّن وربط خانة index باسم
  الـ global من موقع تخزين المسار البطيء؛ صارت GREETING وNUMBERS
  وCalculator وtotal وcountdown وjson وmath بأسمائها الحقيقية.
- **نداءات kwargs** vectorcall المضمّنة (`json.dumps(CONFIG,
  sort_keys=True)`)، وبصمات helpers جديدة (print، list_append، range،
  isinstance، long digit add)، وتصحيح خانات CPython 3.12
  (tp_iter/tp_iternext/tp_richcompare)، وrichcompare reflected،
  وبروتوكول iterator كامل (for حقيقي في `total`، while كامل في
  `countdown`).
- **جسم الوحدة بالدليل**: تسلسل ثوابت جسم الوحدة بترتيب أول حاجة
  تنفيذية؛ imports بدرجات ثقة (high/medium تُكتب كودًا، low تعليقًا)،
  تعيينات globals بترتيب التسلسل بلا ازدواج في
  `_RECOVERED_CONSTANTS`، defaults وقواعد كلاسات مسترجعة موسومة
  heuristic، دوال متداخلة مرفوعة موسومة، async من `code_kind`،
  والحارس آخر عبارة موسومًا أنه مستنتج.
- **شبكة أمان إعادة البناء**: كتلة فارغة أو سطر غير قابل للتجميع
  يُصلح/يُستبدل بمكان صريح مسمى في unknowns بدل إسقاط الوحدة كلها
  إلى fallback — هذا أنقذ وحدة `requests_cases` كاملة (كانت تخرج
  3 أسطر، صارت بنية 61/61 وثوابت 326/343).
- **قياس التكافؤ**: سيناريوهات معلنة بنفس argv/env للطرفين، مجلد
  عمل منفصل، مقارنة stdout/stderr/exit code والملفات الناتجة،
  الأصلي مرتين للحتمية، وأول اختلاف مسمى. وضع module يُقاس بغلاف
  متماثل للطرفين (تحميل كوحدة ثم نداء `main()`) لأن الوحدة
  المترجمة لا تفعل شيئًا عند الاستيراد.
- **عيّنتان جديدتان**: `behavior_cases` (argv/env/ملفات/exit 3/
  globals تُعدّل) و`requests_cases` (822 سطرًا، 11 كلاسًا، 56 دالة،
  سترنجات عربية 77 وإنجليزية 233 فريدة، requests حقيقي ضد خادم
  HTTP محلي حتمي، requests 2.34.2).

## القياس قبل/بعد (15 ملفًا: 5 عيّنات × module/standalone/onefile)

| العيّنة | ثوابت | بنية | نسبة | أجسام كاملة+جزئية | تكافؤ |
|---|---|---|---|---|---|
| sample_app module | 22/22 | 9/9 | 9/9 | 7+1 | فشل |
| sample_app standalone | 22/22 | 9/9 | 9/9 | **8+0** | **ناجح 1/1** |
| sample_app onefile | 22/22 | 9/9 | 9/9 | **8+0** | **ناجح 1/1** |
| edge_cases ×3 | 43/43 | 22/22 | 24/26 | 16–18+3–5 | فشل |
| bodies_cases ×3 | 77/77 | 22/22 | 22/23 | 13–18+3–8 | فشل |
| behavior_cases ×3 | 51/51 | 7/7 | 8/8 | 4–5+2–3 | فشل 0/3 سيناريو |
| requests_cases ×3 | 326/343 | 61/61 | 57/66 (module) | 33–36+20–23 | فشل |

في 0.2.0 كان التكافؤ فاشلًا 9/9 والأجسام الكاملة 5/9 و5–6/24
و5–6/22. الآن التكافؤ **ناجح 2/15 ملفًا (سيناريوهات 2/21)**:
`sample_app` standalone وonefile يطابقان الأصلي stdout/stderr/exit
حرفيًا. الثوابت بالخط عبر الكل: عربي 414/438، إنجليزي 921/948.
طبقة py-cdec لم تنحدر: 290→131 compile (45%) و389→140 (36%)
و292→131 و331→132 في العيّنتين الجديدتين.

## عيّنة requests الختامية منفصلة

سورس كامل من تأليفنا (`fixtures/src/requests_cases.py`، داخل
الحزمة): عميل API بكلاسات استثناءات وإعدادات وdataclass وRetryPolicy
وMessageCatalog وخادم محلي، سترنجات عربية 77 وإنجليزية 233 فريدة.
بُني بالأوضاع الثلاثة بنجاح (module ‏729,272 B، standalone
‏11,175,176 B، onefile ‏11,434,200 B بعد فشل أول مسمى: امتلاء
`/tmp` أثناء LTO). القياس: ثوابت 326/343 في كل وضع (عربي 69/77،
إنجليزي 226/235)، بنية 11/11 كلاسًا و50/50 دالة، أجسام
33–36 كاملة و20–23 جزئية من 56، py_compile ناجح، والتكافؤ فاشل
3/3: module يقف عند سطر 4 (`AttributeError` في MessageCatalog.get)،
وstandalone/onefile عند سطر 1 (`memory load` غير مسترجع في
`main`). الناقص من السترنجات محدد: قيم قاموسي رسائل الأخطاء
وdocstring و`PLAIN_TEXT_BODY` بصيغة escaped.

## الأدوات المسماة

REA 6.10.1 وpwntools 4.15.0 وGhidra 12.2 وRizin 0.9.1 اشتغلت كلها
بنفسها على standalone الحقيقية واتفقت على عناوين impl الثمانية
و`main=0x27c00`؛ REA أظهر imports عبر `__import__` مرتين وخانات
globals متسلسلة ونداء main دون مقارنة `__name__` ظاهرة. فشلان
حرفيان موثقان (مهلة بدء REA وامتلاء `/tmp`) مع بديليهما الناجحين.
التفاصيل في `tool-verification.md`.

## الحدود بصدق

- التكافؤ مثبت في عيّنة واحدة بوضعين فقط؛ الباقي فاشل بأسباب
  مسماة: `arithmetic` remainder غير مربوطة في مسار `b != 0`
  (UnboundLocalError)، `behavior_cases` main فيه `_v_r12` غير مربوط
  ونداءات مشوّهة، edge فيه closures/async/comprehensions جزئية،
  وrequests main فيه memory load غير مسترجع.
- اقتران التعيينات والـdefaults وقواعد الكلاسات والحارس heuristic
  موسوم، لا ادعاء أصل.
- PE/Mach-O/arm64 مختبرة صناعيًا فقط، وTermux الحقيقي غير مختبر،
  وصيغة onefile القديمة جدًا غير مدعومة.
- لا نشر GitHub/PyPI ولا Telegram — النشر بأمر المستخدم وحده.
