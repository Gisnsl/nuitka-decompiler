# تقرير nuitka-decompiler 0.1.0

التاريخ: 2026-12-20 (Asia/Aden). مشروع مستقل تمامًا، بُني من الصفر.
مصدر Nuitka مفتوح المصدر (4.5rc5، AGPL-3.0) دُرس لمعرفة حقائق
الصيغة فقط؛ لم يُنسخ كوده ولم يُشحن في الحزمة. العيّنات مترجمة
بـ Nuitka 4.4.4 على CPython 3.12.16 (x86_64 Linux).

## ما بُني

- CLI: `nuitka-decompiler -i <input> -o <output_dir>` مع `--help`
  و`--version` وتقدم مرئي بثماني مراحل، ومهلة لكل مرحلة.
  مدخل `.py` يُرفض برسالة واضحة وخروج 2 بلا مخرجات وهمية.
- كشف ELF/PE/Mach-O وNuitka بأدلة مسماة مع الأوفست.
- فك onefile static (payload مضمّن أو overlay، zstd عبر حزمة
  zstandard أو `compression.zstd` أو ctypes libzstd أو أمر `zstd`)،
  مع رفض path traversal وCRC الخاطئ، وبلا تنفيذ أبدًا.
- تحديد وتحليل constants blob: أقسام مسماة لكل module، كل الـ tags
  (نصوص/bytes/أرقام/tuple/list/dict/set/frozenset/slice/range/
  builtins/blob-data/code records بوسائطها ومتغيراتها المحلية
  وأسطرها)، ولا يُقبل مرشح إلا إذا فُكّت السلسلة كاملة بدقة.
- استخراج قسم `.bytecode` إلى ملفات `.pyc` بهيدر سحري صحيح.
- تحليل native: أقسام ورموز واستيرادات وPLT ودوال (رموز +
  `.eh_frame` FDE + PE `.pdata` + Mach-O function starts)، ورفع
  أحداث استدعاء/سلاسل/فروع بـ المفكك الخارجي الاختياري آنذاك.
- إعادة بناء `.py` لكل module: imports مرشحة موسومة، تعيينات
  ثوابت مقترنة بترتيب ثوابت جسم الوحدة (heuristic موسوم)،
  docstrings مرشحة، كلاسات وميثودز ودوال بتوقيعات حقيقية
  (الوسائط مفصولة عن المتغيرات المحلية بـ `arg_count`)،
  وأجسام `raise NotImplementedError` صريحة حيث لم تُسترجع.
- تقارير `report.json` و`report.md` بثقة heuristic ومجهولات مسماة.

## القياس طبقة طبقة (`tools/measure.py`)

عيّنتان من تأليفنا (`fixtures/src/sample_app.py` و
`fixtures/src/edge_cases.py`: دوال/كلاسات/if/for/while/try/
generators/decorators/closures/async/comprehensions/f-strings/
نص عربي/ثوابت متنوعة)، كلٌّ في module وstandalone وonefile —
6 ملفات ثنائية حقيقية. البيانات الكاملة:
[`measure-0.1.0.json`](measure-0.1.0.json).

| الطبقة | sample_app ×3 | edge_cases ×3 |
|---|---|---|
| الكشف (ELF+Nuitka+نسخة بايثون) | ok | ok |
| فك onefile | ok | ok |
| الثوابت في `.py` المسترجع | 22/22 | 43/43 |
| البنية (دوال+كلاسات) | 9/9 | 22/22 |
| `py_compile` للمسترجع | 1/1 | 1/1 |
| التكافؤ السلوكي | **فشل** | **فشل** |

أرقام إضافية مقاسة: constants blob في module عند offset 343776
(3 أقسام، 188 ثابتًا، صفر أخطاء)؛ standalone ‏483 ثابتًا و290
ملف `.pyc` مستخرجًا (edge_cases: ‏668 ثابتًا و389 `.pyc`)؛
onefile فُكّ منه ملفان (البرنامج + libpython) وحُلّل البرنامج
الداخلي. اختبارات الوحدة: 55/55 ناجحة.

## الفشل المسمّى

- **أجسام الدوال غير مسترجعة** في الملفات stripped: الدوال
  الـ native بلا أسماء، فأنماط الاستدعاء المرفوعة (18,362 حدثًا
  في عيّنة module وحدها) لا تُنسب لدوال بايثون بثقة بعد.
  لذلك التكافؤ السلوكي فشل في 6/6: المسترجع يعرّف البنية
  والثوابت الصحيحة ولا ينفّذ المنطق الأصلي. لا ادعاء 100%
  ولا تكافؤ في هذا الإصدار.
- صيغة onefile القديمة جدًا (`KA` قبل TOC) غير مدعومة وتُبلَّغ
  «غير موجود».
- PE وMach-O وarm64: مختبرة بترويسات صناعية فقط، بلا عيّنة
  حقيقية بعد. Termux الحقيقي غير مختبر.
- `CodeRecord.filename` غير مخزّن في الصيغة أصلًا فيبقى `None`.

## الأدوات المسماة

REA وpwntools وGhidra وRizin شُغّلت كلها بنفسها على العيّنة،
بالأوامر والمخرجات والفشل الحرفي الأولي في
[`tool-verification.md`](tool-verification.md) وملفات الإثبات
تحت `artifacts/`. باختصار: REA ‏6.10.1 (`healthy: true`،
653 procedure)، pwntools ‏4.15.0 (146 PLT، checksec كامل)،
Ghidra ‏12.2 headless (504 دوال، تصدير C)، Rizin/rz-bin ‏0.9.1
(327 دالة بـ `aaa`). فروق عدّ الدوال بين الأدوات موثقة بتعريفاتها.
