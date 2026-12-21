# CFG Core — بحث وقياس (nuitka-decompiler 1.0.0)

النواة: `src/nuitka_decompiler/vendor/py_cdec/cfg.py` — stdlib فقط، بلا أي
اعتماد على `bytecode` أو NetworkX أو pyelftools ، وبلا أي كود
منسوخ من المشاريع المدروسة أدناه (أفكار فقط، أعيد تنفيذها من الصفر).

## 1. المشاريع المدروسة فعليًا

استُنسخت بحثيًا في `~/workspace/research/` (depth 1) وقُرئ كودها وتراخيصها.
لا يُشحن أي جزء منها في الحزمة.

| المشروع | الـ commit المدروس | الترخيص | ما قُرئ |
|---|---|---|---|
| vstinner/bytecode | `f7984c76` (2026-03-30) | MIT (`COPYING`) | `src/bytecode/cfg.py` (1056 سطرًا)، `instr.py` |
| rocky/python-control-flow | `a310dbf1` (2026-02-08) | MIT (`LICENSE`) | `cfg.py`, `bb.py`, `dominators.py`, `graph.py`, `traversals.py`, `build_control_flow.py` |
| biefung/py312-decompiler | `ddb48f47` (2026-02-05) | MIT (`LICENSE`) | `decompiler/cfg.py` (486), `structures.py` (558), `stack.py` |
| hoffmann-topos-lab/PythonDeInterpreter | `152085ba` (2026-04-26) | **GPL-3.0** (`LICENSE`) | `utils/cfg.py` (199), `Decompiler/stack_sim.py` (2068), `patterns.py` (1774) |
| rocky/python-xdis | `1754b19f` (2026-12-12) | **GPL** (`COPYING` نص GPL-2؛ `pyproject.toml` يقول GPL-3.0-or-later) | `xdis/bytecode.py`, `instruction.py`, `magics.py`, `opcodes/` |

ملاحظة عن العنوان الأول: `github.com/python/bytecode` غير موجود (فشل
`git ls-remote` بطلب مصادقة، أي لا مستودع عام بهذا الاسم). المشروع
المقصود بمكتبة `bytecode` هو `github.com/vstinner/bytecode`، وهو ما
دُرس. لم يُدَّعَ دراسة مستودع غير موجود.

### الأفكار المأخوذة من كل مشروع (فكرة فقط، لا كود)

- **vstinner/bytecode**: فكرة أن حساب عمق المكدس يحتاج تتبعًا خاصًا
  لبداية المعالج (handler start size) وأصغر عمق داخل المنطقة المحمية،
  وأن الكتل الميتة تُحفظ وتُعلن بدل حذفها. عندنا: `StackState` بـ
  min/max داخل الكتلة، وعمق المعالج يُزرع من جدول الاستثناءات،
  والكتل غير القابلة للوصول تُبلَّغ بـ `unreachable_blocks()`.
  لم نأخذ نموذجه التعديلي (Labels/TryBegin/TryEnd وإعادة توليد
  bytecode) لأنه مكتبة تعديل، لا تحليل لفكّ ترجمة.
- **rocky/python-control-flow**: تصنيف الكتل بأعلام (flags: entry/exit/
  join/loop/dead-code)، عقدة خروج افتراضية واحدة لحساب
  post-dominators، خوارزمية Cooper التكرارية للـ immediate dominators
  (مرجعها الأصلي ورقة Rice المذكورة عندهم)، وتصنيف حواف join/looping.
  عندنا: `BasicBlock.flags`، `exit_node`، Cooper في
  `_immediate_dominators`، و`merge_points()`. لم نأخذ رسم DOT ولا
  بنية DiGraph الخاصة بهم.
- **biefung/py312-decompiler**: أنواع حواف صريحة (FALL/JUMP/TRUE/FALSE/
  EXHAUSTED/NEXT/EXCEPTION)، قادة (leaders) من أهداف القفز وأهداف
  المعالجات، وكائنات بنية (Loop/Conditional/TryExcept) فوق CFG.
  عندنا: نفس تقسيم أنواع الحواف تقريبًا بأسماء نصية، و`StructuredNode`.
  لم نأخذ اعتماده على NetworkX للمهيمنات (عنده `detect_all` يرجع
  فارغًا بلا NetworkX) ولا قصره على 3.12.
- **PythonDeInterpreter** (GPL — أفكار فقط قطعًا): قادة من حدود مناطق
  الاستثناء (start/end/target) لا الهدف فقط، محاكاة مكدس بنقطة ثابتة
  (fixpoint) مع دمج عند نقاط الالتقاء (phi عند اختلاف القيم)، وتصنيف
  كتل المعالج. عندنا: حدود المنطقة قادة، ونقطة ثابتة لعمق المكدس مع
  إعلان التعارض بدل اختراع قيمة. لم نأخذ محاكاة التعبيرات ولا
  أنماطه الخاصة بـ 3.12 ولا أي كود.
- **rocky/python-xdis** (GPL — أفكار فقط قطعًا): فصل طبقة فكّ الترميز
  حسب النسخة (opcodes/magics لكل إصدار) عن التحليل، ومعالجة
  `co_exceptiontable` كبيانات (start/end/target/depth/lasti)، وفكرة
  أن هدف القفز يُحسب بقاعدة النسخة لا يُفترض. عندنا: حساب
  `jump_target()` بقواعد 3.9/3.10/3.11+ المقاسة، وجدول أثر مكدس لكل
  نسخة. لم نأخذ جداول opcodes ولا أي كود؛ فكّ الترميز عندنا من
  `main.get_instructions_for` الموجود أصلًا في المشروع.

## 2. المفسرات والعينات الحقيقية

ثُبّتت عبر `~/workspace/tools/bin/uv python install 3.9 3.10 3.11 3.12
3.13 3.14` وتُحقق من نسخها الفعلية بتشغيلها:

| النسخة | المفسر الفعلي |
|---|---|
| 3.9 | Python 3.9.25 |
| 3.10 | Python 3.10.22 |
| 3.11 | Python 3.11.18 |
| 3.12 | Python 3.12.16 |
| 3.13 | Python 3.13.18 |
| 3.14 | Python 3.14.10 |

`tools/cfg_samples.py` يولّد `.pyc` حقيقية بكل مفسر (المفسر الهدف نفسه
يترجم، لا المضيف): عينة `common` (if/elif، for+continue+break+else،
while+else، try/except/finally، try/except/else، with، حلقات متداخلة
for/for/while، boolean قصير الدائرة، ternary، comprehension، generator،
call، كود ميت) لكل النسخ، و`match` من 3.10، و`except*` من 3.11، مع
`manifest.json` فيه magic وSHA-256 وحجم كل ملف وسبب مسمى لكل تخطٍّ.
الاختبارات تولّد العينات وقت التشغيل وتقرأها على المضيف عبر
`main.read_pyc_file` ثم تبني CFG بنسخة الملف.

## 3. اختلافات النسخ المقاسة (لا تخمين)

قِيست بمقارنة `dis` الأصلي لكل مفسر مع مخرجات مفكّك المشروع عبر النسخ،
وبـ `dis.stack_effect` لكل opcode بكل مفسر:

- **3.9**: وسيط القفز إزاحة بايت مطلقة، والقفزات النسبية
  (`JUMP_FORWARD`/`FOR_ITER`/`SETUP_*`) هدفها `offset + 2 + arg`.
  المعالجات بـ `SETUP_FINALLY`/`SETUP_WITH` (لا جدول استثناءات)،
  ودخول المعالج يدفع +6 على المكدس (+5 لـ `SETUP_ASYNC_WITH`).
- **3.10**: الوسيط يعدّ تعليمات؛ المطلق `arg*2` والنسبي
  `offset + 2 + arg*2`. ظهر `match` (`MATCH_SEQUENCE` إلخ).
- **عيب مقاس في مفكّك المشروع**: `argval` للقفزات النسبية في 3.9/3.10
  هو الوسيط الخام المُقاس (7/22 قفزة خاطئة في 3.9 و6/24 في 3.10 على
  عينة القياس الأولى)، فكانت حلقات `f_nested` تُحسب صفرًا وكتل try
  غير قابلة للوصول. النواة تحسب الهدف بنفسها لهذه الحالات
  (`jump_target`)؛ إصلاح `main.py` نفسه خارج ملكية هذه الجولة ويُبلَّغ
  لوكيل الربط.
- **3.11+**: `argval` هدف مطلق صحيح (0 عدم تطابق مع `dis` الأصلي على
  كل قفزات العينات)، المعالجات من `co_exceptiontable`
  (start/end/target/depth/lasti)، وعمق دخول المعالج =
  `depth + 1 + (1 إن lasti)` — تحقق بأن كل كتل try/with المعروفة
  العمق اتسقت بلا تعارض. أسماء قفز جديدة
  (`POP_JUMP_FORWARD_IF_*` في 3.11 فقط)، `RESUME`، `PUSH_NULL`،
  `PRECALL`+`CALL` (أثر CALL ثابت −1 في 3.11، و`−argc−1` من 3.12).
- **3.12+**: `FOR_ITER`/`SEND` عند الاستنفاد يُبقيان المكرِّر على
  المكدس حتى `END_FOR`/`END_SEND` (قبلها يُزال فورًا) — أثر القفز
  مختلف فعليًا. comprehension مضمّنة (inlined) من 3.12 فتظهر حلقتها
  ومناطق استثنائها في نفس الدالة. `RETURN_CONST`، و`LOAD_ATTR`/
  `LOAD_GLOBAL` ببت علم يغيّر أثر المكدس.
- **3.13/3.14**: تعليمات مدمجة (`LOAD_FAST_LOAD_FAST` إلخ)،
  `MAKE_FUNCTION` أثره ثابت 0، وفي 3.14 `LOAD_SMALL_INT`/
  `LOAD_FAST_BORROW`/`NOT_TAKEN`/`POP_ITER` وأثر `RETURN_VALUE` صار 0
  بدل −1. جدول الأثر مضمّن لكل نسخة على حدة؛ opcode غير مقاس لنسخة
  ما يرجع `None` معلنًا، لا قيمة مستعارة من نسخة أخرى.

## 4. مكوّنات النواة وحالتها

كلها منفذة ومختبرة: Basic Blocks (قادة: دخول/أهداف قفز/ما بعد
قفز أو return/حدود مناطق الاستثناء وأهدافها)، Successors/Predecessors
بحواف مصنفة (fallthrough/jump/true/false/next/exhausted/exception)،
Dominator Tree وPost-Dominator Tree (عقدة خروج افتراضية) وImmediate
Dominators (Cooper) وDominance Frontier و`dominates/post_dominates`،
Natural Loops (back edge عبر الهيمنة، جسم، تعشيش، نوع for/while،
حواف خروج ودخول)، Irreducible Detection (SCC بأكثر من مدخل على الرسم
العادي بلا حواف استثناء)، Exception Edges (جدول 3.11+ وSETUP قبلها)،
Stack State Propagation لكل كتلة (دخول/خروج/min/max + سبب مسمى عند
الجهل، أثر فرع مأخوذ/غير مأخوذ لكل حافة، زرع عمق المعالج)، Merge
Points، Unreachable Blocks، Nested Loops (`loop_depth` وparent/children)،
وواجهة Structuring: `graph.structure()` ترجع شجرة `StructuredNode`
(sequence/block/if/match/loop/try/irreducible/goto) تقسّم الكتل القابلة
للوصول مرة واحدة بالضبط، وتعلن الحواف غير القابلة للهيكلة في
`detail["unstructured"]` بدل فرض هيكلة. `to_dict()` للرسم والشجرة
قابل للتسلسل JSON لوكيل الربط. الخوارزميات تكرارية (لا recursion)
مع حرّاس حدود؛ دالة 600 فرع if تُبنى وتُهيكل بلا hang.

## 5. أرقام الاختبارات لكل نسخة

الأمر: `python3 -m unittest tests.test_cfg` (33 اختبارًا: 25 أصلية +
8 جديدة منها اختبار عبر النسخ بفروع subTest لكل نسخة). النتيجة على
المضيف (3.12.3): `Ran 33 tests ... OK`. وشُغّلت المجموعة نفسها
بكل مفسر أصليًا: 3.9 و3.10 `OK (skipped=1)` (تخطي معلن لاختبار
parity قديم خاص بـ ≥3.11)، و3.11–3.14 `OK` بلا تخطي.

أعداد العينات الحقيقية لكل نسخة (من مخرجات الاختبار نفسه؛
`stack_known` يعدّ الكتل القابلة للوصول المعروفة العمق):

| النسخة | دوال | كتل | عمق معروف/قابل للوصول | مهيكلة كاملة | تقسيم صحيح |
|---|---|---|---|---|---|
| 3.9 | 13 | 65 | 61/61 | 13/13 | 13/13 |
| 3.10 | 14 | 70 | 70/70 | 14/14 | 14/14 |
| 3.11 | 15 | 107 | 107/107 | 14/15 | 15/15 |
| 3.12 | 15 | 117 | 117/117 | 14/15 | 15/15 |
| 3.13 | 15 | 116 | 116/116 | 14/15 | 15/15 |
| 3.14 | 15 | 120 | 120/120 | 14/15 | 15/15 |

الكتل الأربع غير القابلة للوصول في 3.9 (نسخ finally ميتة وكتلة ما بعد
while) مُبلَّغة كـ unreachable لا محذوفة. الحالة الوحيدة غير المهيكلة
كاملة هي `f_except_star` (3.11+): سلاسل معالجات except* تتشارك ذيولًا
غير خروجية فتُعلن goto بدل فرض هيكلة، مع بقاء التقسيم صحيحًا.

## 6. الحدود بصدق

- مناطق ما قبل 3.11 تقريبية: المنطقة المحمية `[setup+2, handler)`
  معلنة في `region["source"] == "setup_opcode"`؛ قد تشمل كتلًا بعد
  `POP_BLOCK` داخل المدى. عمق المعالج قبل 3.11 مشتق من عمق كتلة
  الـ SETUP + الدفع المقاس، لا من جدول.
- شكل حلقات 3.9 المتداخلة irreducible فعليًا بمقياس SCC (خروج while
  يقفز مباشرة لرأس FOR_ITER المحيط) ويُبلَّغ كذلك؛ الحلقات الطبيعية
  الثلاث تُكتشف رغم ذلك.
- الهيكلة واجهة مناطق، لا توليد مصدر: لا تستنتج elif/else دلاليًا ولا
  تعبيرات شرط؛ هذا عمل وكيل الربط فوق `StructuredNode`. حارس عمق
  300 يعلن goto بدل تجاوز حد recursion في التداخل الشديد.
- عمق المكدس يُسحب (يُعلن مجهولًا بسبب مسمى) إذا أي سلف قابل للوصول
  لم يؤكده أو تعارضت القيم؛ لا تخمين. opcode بلا أثر مقاس لنسخته
  يجعل عمق كتلته مجهولًا ويُسجل في `graph.unknown_ops`.
- لم يُقَس الأداء على دوال ضخمة واقعية (أكبر عينة 600 فرع صناعية)؛
  التعقيد عمليًا خطي/شبه خطي لكن بلا ادعاء رقم.
