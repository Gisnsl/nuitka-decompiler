# خط أساس النسخة المرسلة — جولة nuitka-decompiler الكبرى

التاريخ: 2026-12-21 (كل التوقيتات UTC ما لم يُذكر غير ذلك؛ Asia/Aden = UTC+3).
الشجرة: `~/workspace/nuitka-decompiler-next/nuitka-decompiler/` كما أُرسلت
(150 ملفًا). وكلاء آخرون يعدّلون `src` بالتوازي، فجُمّدت نسخة مطابقة في
`/tmp/nd-baseline` عند 09:26:16 UTC (بصمة manifest للملفات الـ150:
`d11ff79cb8b00561c01bb71fb862866d019ec948decb54eef11bd1e1b1f9ce20`)
وكل أرقام خط الأساس أدناه من تلك النسخة المجمّدة، لا من الشجرة الحية.
المضيف: Python 3.12.3 (`/usr/bin/python3`)، وCPython 3.14.10 متاح عبر uv
للمجموعة الموسعة.

الفرق الوحيد عن شجرة 1.0.0 السابقة (`~/workspace/nuitka-decompiler/`،
لم تُلمس؛ قُرئت للمقارنة واستُعيرت عيّناتها المبنية قراءةً فقط):
`vendor/py_cdec/cfg.py` و`tests/test_cfg.py` و`tests/test_features.py`
جديدة، وتعديلات في `vendor/py_cdec/main.py` و`cli.py` و`reconstruct.py`
و`tests/test_corpus100.py` و`tests/test_py_cdec_314.py` وREADME وCHANGELOG.
لا ذكر للمشروع الآخر ولا لمفكك خارجي في الشجرة المرسلة (grep على ‎.py/.md/.toml‎).

## 1) الاختبارات كما أُرسلت (بلا عيّنات مبنية)

الأمر (09:26:23–09:27:22 UTC، 57.5s):

```
cd /tmp/nd-baseline
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

النتيجة: **Ran 324 tests — OK (skipped=81)**، صفر فشل، صفر expected
failure (اختباراتها تخطّت لغياب العيّنات)، 243 ناجحًا. الـ81 skip =
76 اختبارًا + 5 subTest، كلها مسماة السبب: غياب `fixtures/build`
(الشجرة المرسلة تحمل `fixtures/src` فقط) عدا `zstandard not available`
واحد و`host is not 3.13/3.14` واحد. أبرز المتخطّي: test_behavior كله
(24/24)، test_arch ‏11/21 (كل عيّنات cross)، test_attribute ‏7/13،
test_bodies ‏10/23.

الجديد في العدد: 294 (1.0.0 لمسات أخيرة) ← 324: ‏test_cfg ‏25 و
test_features ‏5 كلها خضراء هنا، والباقي من تعديلات corpus/py_cdec.

مجموعة py_cdec الموسعة داخل نفس التشغيل (بلوب 3.14.10 على مضيفَي
3.14 و3.12): **total=196 converted=196 compiles=196 behav=172
crash/hang/oom=0**؛ فشلات behav المسماة: `comparisons_chained`،
`exception_group`، `exceptions_custom`، `match_case`،
`try_except_finally`، `walrus_operator`. أي 86/98 لكل مضيف، أعلى من
68/98 في 1.0.0 ومن 79/98 المكتوبة في README المرسلة.

## 2) الاختبارات بالعيّنات المبنية + قياس 1.0.0

الشجرة المرسلة بلا `fixtures/build` ولا `.venv-fixtures`، ومصادر
العيّنات مطابقة لشجرة 1.0.0، فربطتُ العيّنات المبنية هناك بروابط
رمزية داخل النسخة المجمّدة فقط (قراءة وتنفيذ، بلا كتابة فيها):

```
ln -s ~/workspace/nuitka-decompiler/fixtures/build /tmp/nd-baseline/fixtures/build
ln -s ~/workspace/nuitka-decompiler/.venv-fixtures /tmp/nd-baseline/.venv-fixtures
cd /tmp/nd-baseline
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

النتيجة (09:27:32–09:38:31 UTC، 658s تحت تنافس CPU مع وكلاء
متوازيين): **Ran 324 — OK (skipped=2, expected failures=10)**، صفر
فشل غير مسمى، 312 ناجحًا.

- الـskipان: `test_onefile.TestParseOnefile.test_overlay_zstd_compressed`
  ‏(`zstandard not available` على مضيف 3.12) و
  `test_py_cdec_314.TestMagicAndDecoder.test_decoder_matches_native_dis_on_matching_host`
  ‏(`host is not 3.13/3.14`).
- الـexpected failures العشرة مسماة: سلوكية standalone لعيّنات
  behavior_cases وbodies_cases وedge_cases وrequests_cases
  (اختباران لكل: `test_behavior_matches_original` و
  `test_main_and_module_body_have_no_unknown_placeholders`)، واثنان في
  `test_bodies100.NamedFailureTests`:
  `test_arithmetic_remainder_bound_on_both_paths` و
  `test_requests_main_has_no_memory_load_placeholder`. نفس العشرة في
  1.0.0؛ لم ينحدر شيء ولم يُصلح منها شيء بعد في النسخة المرسلة.
- test_arch كامل 21/21 بالعيّنات cross (aarch64/armv7/i686 ELF و
  PE بكل المعماريات وMach-O/fat وبروبات qemu)، وtest_cfg ‏25/25،
  وtest_features ‏5/5.

قياس `tools/measure.py` على نفس النسخة المجمّدة والعيّنات
(09:46:23–09:57:23 UTC، exit 0؛ JSON محفوظ في
`docs/reports/measure-baseline-next.json`):

```
cd /tmp/nd-baseline
PYTHONDONTWRITEBYTECODE=1 python3 tools/measure.py \
  --out ~/workspace/nuitka-decompiler-next/measure-out-baseline \
  --json /tmp/nd-measure-baseline.json
```

| الطبقة | النسخة المرسلة | 1.0.0 (لمسات أخيرة) |
|---|---|---|
| سترنجات في التقرير | **1980/1980** (عربي 576/576، لاتيني 1224/1224) | 1980/1980 |
| سترنجات في السورس | 1977/1980 (الناقص `b''` ×3 أوضاع strings_cases) | 1977/1980 |
| ثوابت | 2073/2073 (عربي 603/603، إنجليزي 1200/1200) | 2073/2073 |
| structure_detail | **3401/3408 = 99.79%** (imports ‏74/78، assignments ‏390/393) | 99.79% |
| أجسام | 256 كاملة / 137 جزئية / 3 NotImplemented من 396 | 256 |
| تكافؤ سلوكي | **3/18 ملفًا، 3/24 سيناريو** (sample_app بالأوضاع الثلاثة) | 3/18 |
| كشف / py_compile | 18/18 و18/18 | 18/18 |

**لا انحدار** في أي رقم من أرقام 1.0.0. ملاحظة مسماة:
`docs/reports/measure-1.0.0.json` داخل الشجرة أقدم من اللمسات
الأخيرة (فيه تكافؤ 2/18 وأجسام 252) فلا يُقارن به؛ المقارنة الصحيحة
مع أرقام التقرير النهائية أعلاه، وهي مطابقة.

فشلات التكافؤ الـ15 مسماة كلها في JSON (`first_difference` لكل
ملف): edge ‏(TypeError/NotImplemented عند السطر 4)، bodies
(NotImplemented عند السطر 2)، behavior ‏(TypeError عند argv)،
requests ‏(`AttributeError: 'NoneType' object has no attribute 'get'`)،
strings ‏(`MessageCatalog.get() missing 'locale'`) — بالأوضاع
الثلاثة لكل عيّنة. المعمارية المقاسة هنا x86_64 فقط (18 ملفًا)؛
بقية المعماريات عبر test_arch ‏21/21 أعلاه.

## 3) تقييم إضافات المستخدم

### `vendor/py_cdec/cfg.py` (825 سطرًا) + `tests/test_cfg.py` (397)

محرك CFG مستقل بلا اعتماديات: كتل أساسية، حواف مكتوبة النوع (منها
exception من `co_exceptiontable` و`SETUP_*` قبل 3.11)، dominators و
post-dominators وimmediate، حلقات طبيعية متداخلة، كشف irreducible
(SCC متعدد المداخل)، كتل غير قابلة للوصول، نقاط دمج، وعمق stack
يجيب `None` بدل التخمين. تحققت بنفسي: **25/25 خضراء على كل من
3.9.25 و3.10.22 و3.11.18 و3.12.16 و3.13.18 و3.14.10** (skip واحد
مسمى على 3.9/3.10 لشكل حلقة while داخل for، وهو معلن في CHANGELOG).
النقص الصريح: المحرك **غير مربوط بالطابعة** — لا استيراد له في أي
ملف src آخر (grep)، فإعادة البناء الحالية في main.py قائمة على
أهداف القفز لا على هذا المحرك؛ واختبار «foreign version» يستعمل
marshal المضيف نفسه لا بلوب إصدار آخر، واسم
`test_exception_regions_are_read_for_every_supported_version` أوسع
مما يفعله (يفحص المضيف فقط).

### `vendor/py_cdec/main.py` ‏(3225 ← 4300 سطرًا، +1147/−72)

جوهر الجولة: إعادة بناء if/elif/else وwhile وfor (break/continue)
من أهداف القفز (`_structure_items`/`_build_block`)، طيّ ternary و
and/or وcomprehensions المضمّنة وwalrus بسيط وchained comparison
بوسيط بسيط، فكّ جدول الاستثناءات (`decode_exception_table`/
`exception_regions` مطابقة لـ`dis` باختبار)، marshal يدوي عبر
الإصدارات 3.9–3.14، وإصلاحات صغيرة سليمة (`_version_banner` يمنع
كسر التعليق بسطر جديد في `sys.version`، و`KW_NAMES` صار معالجًا لا
متخطًّى). المقاس: behav المجموعة الموسعة 68/98 ← **86/98** لكل
مضيف بلا crash/hang/OOM. الباقي مسمى: try/except/finally وexcept*
وmatch وchained بوسيط نداء وwalrus داخل comprehension.
تناقضات توثيقية مسماة: README تقول behav ‏79/98 وجدولها 42/49
لبلوب 3.14 وتقول comprehensions «أُعيد بناؤها» ثم «ما زالت مسطحة»
في نفس القسم، وفيها شظية جملة مدمجة («gap is the named...»)؛
وCHANGELOG يعلن walrus/chained مُصلحة في الأعلى و«ما زالت فجوة»
في الأسفل؛ وتعليق test_py_cdec_314 يقول behav ‏84/98 وfloor ‏0.806
بينما المقاس 86/98. الأرقام الفعلية أفضل من المكتوب، لكن التوثيق
يحتاج توحيدًا قبل أي نشر.

### `tests/test_features.py` (355 سطرًا، 33 حالة / 8 مزايا)

قبول لكل ميزة بعملية معزولة (timeout + حد ذاكرة): converted و
compiles وbehav (stdout/stderr/نوع الاستثناء ورسالته) وAST وeffects،
وقائمة `KNOWN_GAPS` من 9 مداخل تفشل إن نجحت فجوة بصمت. مقاس 3.12
حالة-حالة: converted ‏33/33، compiles ‏32/33 (الناقص
`match/match_class` بخطأ مسمى `recovered_source_syntax_error`)،
behav ‏19/33. خضراء على 3.9/3.11/3.13/3.14 أيضًا (behav يُؤكَّد على
3.12/3.14 فقط، والباقي skip مسمى). نقاط ضعف مسماة: (1) مقياسا
`ast` و`effects` يُسجَّلان ولا يُؤكَّدان في أي اختبار (ast مطابق
4/33 فقط)؛ (2) إعلان فجوة على مستوى الميزة كلها يخفي التقدّم
والانحدار داخلها — chained تنجح 2/3 وwalrus ‏1/3 وtry ‏2/7 وmatch
‏1/3، واختبار الفجوات لا يفشل إلا إن نجحت كل الحالات، واختبار
behav يستثني المعلنة كلها.

### `cli.py` و`reconstruct.py` وتعديلا الاختبارات

- cli: فصل `-j/--j` عن `-jobs/--jobs` في مدخلَي argparse بنفس
  `dest` حتى يظهر كلٌّ بقيمته في help ‏3.13+؛ تحققت أن الصيغ الأربع
  و`-j4`/`--jobs=4` تعمل وآخر قيمة تفوز، والثمن تكرار فقرة المساعدة
  مرتين في `--help` (مقصود وموثق في تعليق).
- reconstruct: fallback لاكتشاف وحدات stdlib على 3.9 (بلا
  `sys.stdlib_module_names`) من builtin + مجلدات stdlib؛ تحققت على
  3.9.25: ‏304 أسماء، json/os/sys داخلة وrequests/nuitka خارجة،
  وtest_reconstruct+test_cli ‏20/20 على 3.9.
- test_corpus100: تخطٍّ مسمى حين لا يستطيع المضيف parse مصدر عيّنة
  أحدث منه (match على 3.9) بدل فشل كاذب — سليم، لكنه يعني أن أرضيات
  المقامات لا تُحرس على المضيفات القديمة.
- test_py_cdec_314: رفع floor الـbehav من 0.60 إلى 0.78 — اتجاه
  صحيح، والرقم المكتوب بجانبه غير مطابق للمقاس (أعلاه).

## 4) أمر القياس النهائي القابل للتكرار

```
cd ~/workspace/nuitka-decompiler-next/nuitka-decompiler
python3 tools/final_measure.py
```

يلخّص بتواقيت كل طبقة: المجموعة الكاملة (ran/passed/skipped/
expected failures/failures بالأسماء، مع فصل subTest)، مجموعة py_cdec
من سطر `py_cdec expanded:`، و`tools/measure.py` (سترنجات مصدر/تقرير،
structure_detail، ثوابت، أجسام، تكافؤ ملفات وسيناريوهات بأسباب
الفشل المسماة، وتجميع by_arch/by_mode)، وجرد `fixtures/build/cross`.
يكتب `docs/reports/measure-final-summary.json` وسجلات خام ومخرجات
القياس في `docs/reports/final-measure-logs/<timestamp>/` (تُحذف بعد
القراءة؛ المخرجات ~0.5GB فلا تذهب إلى ‎/tmp‎ — امتلأ tmpfs ‏512MB
في أول محاولة قياس 09:39–09:45 UTC ومات التشغيل exit 120 بلا JSON،
وهو فشل مسمى السبب هنا حتى لا يتكرر)، ولا يكتب في fixtures أو src.
خيارات: `--skip-tests`، `--skip-measure`، `--sample NAME` (يمرَّر
لـmeasure.py)، `--log-dir`. الخروج غير الصفري للفشل غير المسمى فقط.
تنبيه: `tools/measure.py` وحده افتراضيًا يخرج إلى temp dir، فمرّر
`--out` على قرص واسع دائمًا.

تحقق تشغيلي للسكربت (09:58 UTC، على الشجرة الحية لا المجمّدة،
`--skip-tests --sample sample_app`): اشتغل وطبع الملخص وكتب JSON؛
أرقامه آنذاك ليست خط أساس — الشجرة الحية وسط تعديلات متوازية
وعيّناتها تُبنى (sample_app module فقط مبني، وattribution/bodies
فاشلة لحظيًا بـ`body not recovered: main`)، وهذا متوقع أثناء الجولة
ولا يُقارن بخط الأساس المجمّد أعلاه. محلّل سجل الاختبارات في
السكربت تحقق على سجلَّي خط الأساس: عدّ 324/324 في الحالتين،
skip وexpected failures بالأسماء الكاملة.
