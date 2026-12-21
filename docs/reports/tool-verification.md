# التحقق من الأدوات المسماة — تشغيل فعلي على عيّنة Nuitka

التاريخ: 2026-12-20 (Asia/Aden). كل أداة شُغّلت بنفسها على العيّنة؛
المقتطفات أدناه من مخرجات حقيقية، مقصوصة حيث يُشار، والملفات الكاملة
الصغيرة محفوظة تحت `docs/reports/artifacts/`.

## العيّنات

| العيّنة | الحجم | SHA-256 |
|---|---|---|
| `fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so` | 397,112 B | `94af9c1ee43157859ee2feb353bd443720bf499b6a5f564c7163be3f7a603f36` |
| `fixtures/build/standalone/sample_app.dist/sample_app.bin` | 4,619,968 B | `3dd4c986004126803b64c178b5695487089296b9062b9dd24d7fb681b54fc2e8` |
| `fixtures/build/onefile/sample_app.bin` | 9,398,488 B | `b6c5341a7fef149c1129ddec55774ad0e600fdf4790fa3af2b075f2002929cd7` |

- المصدر: `fixtures/src/sample_app.py`، مترجم بـ Nuitka **4.4.4** على
  Python 3.12.16 (`.venv-fixtures/bin/python -m nuitka --version`).
- عند بدء العمل كان standalone قيد الربط وonefile قد فشل أولًا حرفيًا:
  `FATAL: Error, 'onefile' mode on Linux requires 'patchelf' to be installed.`
  ثم اكتمل البناءان أثناء العمل (سجلّا المنسّق ينتهيان بـ
  `Successfully created ...`) فحُلّلا أيضًا: كلاهما ELF x86-64 stripped،
  وكلاهما شُغّل فطبع المخرجات المتوقعة نفسها (8 أسطر، أولها
  `مرحباً بالعالم`) وخرج بـ 0. التفاصيل:
  [`artifacts/extra-fixtures.txt`](artifacts/extra-fixtures.txt).
- فروق علامات مقاسة بعدّ البايتات: `NUITKA_ONEFILE` موجود 5 مرات في
  onefile وصفر في غيره؛ النص العربي و`Calculator` ظاهران في module
  وstandalone وغائبان (مضغوطان) في onefile؛ توقيع zstd
  `28 b5 2f fd` ظهر 16 مرة في onefile وصفر في غيره (عدّ خام، قد يشمل
  مصادفات). المصدر نفسه: `extra-fixtures.txt`.

## 1. REA 6.10.1 — اشتغل ✅

```bash
source ~/workspace/tools/env.sh
timeout 120 rea doctor
timeout 300 rea inspect --provider ghidra fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so
timeout 300 rea decompile --provider ghidra fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so PyInit_sample_app
```

- `rea doctor` خرج 0 وبدأ بـ `healthy: true` / `environment_healthy: true`،
  ووثّق Ghidra 12.2 متاحًا وIDA غير مهيأ. كاملًا:
  [`artifacts/rea-doctor.txt`](artifacts/rea-doctor.txt) (8,513 B).
- أول محاولة `rea inspect` بلا `--provider` فشلت حرفيًا (exit 1):
  `Multiple analysis providers support this target. Choose one with provider_id, --provider, or REA_ANALYSIS_PROVIDER.`
  مع `candidate_ids[2]: ghidra,kuna`. أُعيدت بـ `--provider ghidra`.
- `rea inspect` نجح (exit 0، ~115 ثانية): `format: elf`،
  `architecture: x86_64`، `segment_count: 30`،
  **`procedure_count: 653`**، **`string_count: 820`**،
  `image_base: 0x100000`، و`.text` بحجم 293,096. كاملًا:
  [`artifacts/rea-inspect.txt`](artifacts/rea-inspect.txt) (8,012 B).
- `rea decompile ... PyInit_sample_app` نجح (exit 0، ~141 ثانية) وأعاد
  pseudocode حقيقيًا (مقتطف حرفي من `normalized_result`):

  ```c
  void PyInit_sample_app(void)
  {
    _DAT_0015d4e8 = PTR_s_sample_app_0015fdf8;
    _DAT_0015d508 = &DAT_0015e780;
    PyModuleDef_Init(&DAT_0015d4c0);
    return;
  }
  ```

  كاملًا: [`artifacts/rea-decompile-PyInit_sample_app.txt`](artifacts/rea-decompile-PyInit_sample_app.txt) (5,168 B).
  ملحوظة صدق: مزوّد REA هنا هو Ghidra، لكن التشغيل والإثبات عبر REA
  نفسه (`rea@6.10.1`، `evidence_id`، `rea_version: 6.10.1`)، منفصلًا عن
  تشغيل Ghidra المباشر في القسم 3.

## 2. pwntools 4.15.0 — اشتغل ✅

```bash
TERM=xterm timeout 120 ~/workspace/tools/venv-rea-pwntools/bin/python docs/reports/artifacts/pwntools_probe.py
```

السكربت يستخدم `pwn.ELF` فعليًا (arch/sections/symbols/PLT/GOT/
checksec/search). مقتطف حقيقي:

```text
pwntools version: 4.15.0
arch: amd64 bits: 64 endian: little os: linux
type: DYN
num symbols (symtab/dynsym merged view): 561
  PyInit_sample_app 0x14ee0
PLT entries: 146
GOT entries: 207
checksec:
 RELRO:      Partial RELRO
 Stack:      Canary found
 NX:         NX enabled
 PIE:        PIE enabled
 FORTIFY:    Enabled
search b'Calculator' ['0x5439d', '0x543c8', '0x543eb', '0x543f7', '0x5463b']
search b'\xd9\x85...' ['0x54574']   # بداية «مرحباً» UTF-8
```

- أول تشغيل فشل بخطأ في سكربتي لا في الأداة، حرفيًا:
  `AttributeError: module 'pwn' has no attribute '__version__'` —
  أُصلح بقراءة الإصدار عبر `importlib.metadata`.
- كاملًا: [`artifacts/pwntools-elf.txt`](artifacts/pwntools-elf.txt)،
  والسكربت: [`artifacts/pwntools_probe.py`](artifacts/pwntools_probe.py).

## 3. Ghidra 12.2 (analyzeHeadless) — اشتغل ✅

```bash
source ~/workspace/tools/env.sh
timeout 600 analyzeHeadless /tmp/ghidra-proj nuitka_sample \
  -import fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so \
  -scriptPath /tmp/ghidra-scripts \
  -postScript ExportDecompiled.java docs/reports/artifacts/ghidra-decompiled.c \
  -deleteProject
```

- سكربت التصدير مكتوب لهذه المهمة (يفك `PyInit_*` وأكبر 3 دوال، يقص كل
  دالة عند 6,000 حرف): [`artifacts/ExportDecompiled.java`](artifacts/ExportDecompiled.java).
- النتيجة exit 0؛ التحليل التلقائي 114 ثانية، والسجل ينتهي بـ
  `ExportDecompiled wrote ... functions=504` و`Import succeeded`.
  ذيل السجل: [`artifacts/ghidra-headless.log`](artifacts/ghidra-headless.log).
- المخرجات: [`artifacts/ghidra-decompiled.c`](artifacts/ghidra-decompiled.c)
  (646 سطرًا، 19,236 B). رأسها الحقيقي:

  ```c
  // ExportDecompiled: program=sample_app.cpython-312-x86_64-linux-gnu.so language=x86:LE:64:default non-external functions=504
  // Largest 15 functions (name address body_bytes):
  //   FUN_00138410 00138410 17160
  //   FUN_00110e80 00110e80 11653
  // ===== PyInit_sample_app @ 00114ee0 body_bytes=44 =====
  void PyInit_sample_app(void) { ... PyModuleDef_Init(&DAT_0015d4c0); return; }
  ```

- فرق عدّ موثّق لا مخفي: Ghidra مباشرة عدّ **504** دالة غير خارجية،
  بينما REA أبلغ `procedure_count: 653` (جرد يشمل الخارجية/PLT على
  الأرجح) وRizin عدّ 327 (القسم 4). الأعداد الثلاثة بتعريفات مختلفة.

## 4. Rizin 0.9.1 — اشتغل ✅

```bash
source ~/workspace/tools/env.sh
rizin -v            # rizin 0.9.1 @ linux-x86-64, commit c3a90e92...
rz-bin -I fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so
rz-bin -s fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so | head -n 40
rz-bin -i fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so | head -n 40
timeout 180 rizin -q -c 'aaa; afl~?; afl | head -n 30; izz~?; izz | head -n 30' fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so
```

- `rz-bin -I`: `arch x86`، `bits 64`، `bintype elf`،
  `compiler GCC: (Ubuntu 13.3.0...) 13.3.0`، `stripped true`،
  `canary true`، `nx true`، `relro partial`. مع تحذير حرفي متكرر:
  `ERROR: Cannot determine entrypoint, using 0x00008260.`
  ([`artifacts/rizin-rz-bin-I.txt`](artifacts/rizin-rz-bin-I.txt))
- `rz-bin -s`: أول رمز `208 0x00014ee0 GLOBAL FUNC 44 PyInit_sample_app`
  ثم رموز `imp.Py*`؛ مجموع الأسطر 212.
  ([`artifacts/rizin-rz-bin-s.txt`](artifacts/rizin-rz-bin-s.txt))
- `rz-bin -i`: استيرادات `PyUnicode_FromFormat`، `PyNumber_Negative`، …
  ([`artifacts/rizin-rz-bin-i.txt`](artifacts/rizin-rz-bin-i.txt))
- batch `aaa`: **`afl~?` = 327 دالة**، **`izz~?` = 4081 سلسلة**، مع 4
  أخطاء حرفية `ERROR: Cannot peek memory without specifying an address (esil address: ...)`
  أثناء التحليل. ([`artifacts/rizin-batch.txt`](artifacts/rizin-batch.txt))
- `rz-bin -I` على standalone وonefile أيضًا: كلاهما `elf/x86/64/stripped/canary/nx`
  (ضمن فحص `extra-fixtures.txt` أعلاه بملخصه).

## قياس الأداة نفسها (tools/measure.py) — تجربة أولى

```bash
python3 tools/measure.py --sample sample_app --sample edge_cases \
  --timeout 240 --out /tmp/nuitka-measure-test2 --json /tmp/measure-test2.json
```

نتيجة مقاسة وقتها (الأداة كانت قيد البناء عند بقية الفريق؛ قد تتغير):

| sample | detect | onefile | constants | structure | py_compile | behavior |
|---|---|---|---|---|---|---|
| sample_app (module) | ok | n/a | 22/22 | 9/9 | 3/3 | **failed** |
| sample_app (standalone) | ok | n/a | 22/22 | 9/9 | 3/3 | **failed** |
| sample_app (onefile) | ok | ok | 22/22 | 9/9 | 3/3 | **failed** |
| edge_cases (×3) | skipped — غير مبنية بعد | | | | | |

فشل السلوك محدد: المسترجع يخرج 0 لكن stdout فارغ (0 سطر) مقابل 8 أسطر
للأصلي — أي البنية والثوابت مسترجعة، والتنفيذ المكافئ غير مثبت بعد.
التفاصيل: [`artifacts/measure-sample_app.txt`](artifacts/measure-sample_app.txt).

## الخلاصة

الأدوات الأربع المسماة اشتغلت كلها بنفسها على العيّنة الحقيقية:
REA 6.10.1 (doctor + inspect + decompile)، pwntools 4.15.0 (ELF كامل)،
Ghidra 12.2 headless (تحليل + تصدير C)، Rizin/rz-bin 0.9.1
(-I/-s/-i + batch). الفشلان الوحيدان كانا في طريقة الاستدعاء لا الأداة
(غياب `--provider` في REA، و`pwn.__version__` في سكربتي) وموثّقان
حرفيًا أعلاه مع إصلاحهما.

---

# جولة 0.2.0 — نسبة الدوال native إلى دوال بايثون واتفاق عناوين impl

التاريخ: 2026-12-20 (Asia/Aden). العيّنة نفسها أعلاه (module `.so`
stripped، SHA-256 `94af9c1e…f36`) وstandalone عند الإشارة. الهدف:
هل تستطيع كل أداة إظهار دوال impl الثماني لـ`sample_app`
(`Calculator.__init__/add/describe`، `classify`، `total`، `countdown`،
`safe_divide`، `main`)، وهل تتفق على عناوينها؟ كل رقم أدناه من مخرج
أداة محفوظ في `artifacts/0.2.0-*`.

## اكتشاف بنيوي يفسّر غياب الجدول

لا يوجد `function_table` في البيناري أصلًا: في C المولّد للعيّنة
(`fixtures/build/module/sample_app.build/module.sample_app.c`) الجدول
`function_table_sample_app[]` (8 مؤشرات impl + `NULL`) داخل
`#ifdef _NUITKA_PLUGIN_DILL_ENABLED` فقط. المسار العادي:
`MAKE_FUNCTION_*` تمرّر عنوان impl وسيطًا أول إلى
`Nuitka_Function_New`، وقد ضُمّنت (inlined) في دالة الوحدة. لذلك
بحث «سلاسل مؤشرات متتالية تنتهي بـNULL» محكوم بالفشل هنا، والنمط
البديل هو `lea rdi,[rip+impl]` قبل نداء مشترك. (هذا التفسير من مصدر
البناء المولّد للعيّنة؛ العناوين نفسها كلها من مخرجات الأدوات.)

## 1. pwntools 4.15.0 — اشتغل ✅ (وجد الثمانية بالنمط البديل)

```bash
TERM=xterm timeout 120 ~/workspace/tools/venv-rea-pwntools/bin/python \
  docs/reports/artifacts/0.2.0-pwntools_table.py \
  fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so
TERM=xterm timeout 120 ~/workspace/tools/venv-rea-pwntools/bin/python \
  docs/reports/artifacts/0.2.0-pwntools_table.py \
  fixtures/build/standalone/sample_app.dist/sample_app.bin
```

السكربت (`pwn.ELF`: أقسام/relocations/قراءة `.text`)، المخرجات:
[`0.2.0-pwntools-table.txt`](artifacts/0.2.0-pwntools-table.txt) و
[`0.2.0-pwntools-table-standalone.txt`](artifacts/0.2.0-pwntools-table-standalone.txt).

- module: **لا يوجد قسم `.data.rel.ro`** (`absent`)؛ `.text`
  `0x8260..0x4fb48`؛ relocations ‏520+145، منها **223** addend داخل
  `.text`. أطول سلسلة مؤشرات متتالية إلى `.text` طولها **3** فقط
  (`0x5e878 -> 0x22b70, 0x22f00, 0x24cf0`، منتهية بـNULL) — ليست
  جدول impl، تأكيدًا لغياب الجدول.
- standalone: `.data.rel.ro` موجود لكن حجمه **8 بايت** فقط؛ 11 سلسلة
  طولها 3؛ relocations إلى `.text` عددها **801**.
- النمط البديل (`lea rdi,[rip+disp32]` إلى `.text` مجمّعة بالنداء
  التالي خلال `0x90` بايت): مجموعة واحدة حجمها **8 بالضبط** في كلٍّ
  من module (callee `0x18d80`) وstandalone (callee `0x24e90`)،
  والمجموعتان التاليتان حجمهما 6 و5 (module) و6 و1 (standalone).
  مرشحات module بالترتيب: `0xac50, 0x9210, 0x9c40, 0x103b0, 0xb510,
  0x13e80, 0xf430, 0xc9d0` من مواقع lea ‏`0x11609..0x11af8`.
  مرشحات standalone: `0x1ea90, 0x1f2d0, 0x1fd90, 0x211e0, 0x2e500,
  0x25ca0, 0x26c90, 0x27c00`.

## 2. Rizin 0.9.1 — اشتغل ✅ (يؤكد xrefs، ولا يعدّ impls دوالًا)

```bash
source ~/workspace/tools/env.sh
timeout 300 rizin -q -e scr.color=0 -c 'aaa; echo AFL_COUNT; afl~?; \
  echo XREFS_IMPL; axt @ 0xac50; axt @ 0x9210; axt @ 0x9c40; \
  axt @ 0x103b0; axt @ 0xb510; axt @ 0x13e80; axt @ 0xf430; \
  axt @ 0xc9d0; echo AFL_IMPL_STARTS; afl~0x0000ac50; ...; \
  echo PD_MAKE_FUNCTION_1; pd 12 @ 0x11600; \
  echo PD_IMPL_CLASSIFY_HEAD; pd 8 @ 0x103b0' \
  fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so
```

كاملًا: [`0.2.0-rizin-xrefs.txt`](artifacts/0.2.0-rizin-xrefs.txt).

- `afl~?` = **327** دالة native مقابل 8 impl (+دالة الوحدة = 9 دوال
  بايثون).
- `axt` على العناوين الثمانية: كلٌّ منها له xref واحد `[DATA]
  lea rdi, qword data.000xxxxx` من الموقع نفسه الذي وجده pwntools،
  وكل المواقع داخل `fcn.00010e80` (دالة الوحدة، MAKE_FUNCTION
  مضمّنة فيها). `pd @ 0x11600` يظهر `lea rdi, data.0000ac50` ثم
  `call fcn.00018d80` — الcallee نفسه عند pwntools.
- **فشل مسمى**: `afl~` عند كل عنوان impl فارغ — Rizin لا يعترف بأيٍّ
  من الثمانية دالةً (تظهر `data.*`) لأنها لا تُنادى مباشرة أبدًا.
- فشل استدعاء أول موثّق حرفيًا ثم أُصلح: `axt 0xac50` أعطى
  `ERROR: Wrong number of arguments passed to 'axt'` وأوقف الـbatch؛
  الصيغة الصحيحة `axt @ 0xac50`. وبقيت أخطاء التحليل الحرفية من
  0.1.0: `ERROR: Cannot determine entrypoint, using 0x00008260.` و4×
  `ERROR: Cannot peek memory without specifying an address (esil ...)`.

## 3. Ghidra 12.2 (analyzeHeadless) — اشتغل ✅ (xrefs نعم، دوال لا)

```bash
source ~/workspace/tools/env.sh
mkdir -p /tmp/ghidra-scripts-0.2.0 /tmp/ghidra-proj-0.2.0
cp docs/reports/artifacts/0.2.0-ExportImplXrefs.java.txt \
   /tmp/ghidra-scripts-0.2.0/ExportImplXrefs.java
timeout 600 analyzeHeadless /tmp/ghidra-proj-0.2.0 nuitka_sample_020 \
  -import fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so \
  -scriptPath /tmp/ghidra-scripts-0.2.0 \
  -postScript ExportImplXrefs.java \
  "$PWD/docs/reports/artifacts/0.2.0-ghidra-impl-xrefs.txt" \
  11609:ac50 1168e:9210 11713:9c40 11944:103b0 \
  119b1:b510 11a1e:13e80 11a8b:f430 11af8:c9d0 -deleteProject
```

المخرجات: [`0.2.0-ghidra-impl-xrefs.txt`](artifacts/0.2.0-ghidra-impl-xrefs.txt)،
السجل: [`0.2.0-ghidra-headless.log`](artifacts/0.2.0-ghidra-headless.log)
(`Import succeeded`، exit 0).

- **504** دالة غير خارجية (كما في 0.1.0) مقابل 8 impl.
- لكل مرشح: `impl_function=NONE` (**8/8**) — Ghidra لم ينشئ دالة عند
  أي عنوان impl، للسبب نفسه عند Rizin (لا نداء مباشر). و`xref_count=3`
  لكلٍّ منها: xref ‏`DATA` من موقع lea نفسه داخل
  `FUN_00110e80` (دالة الوحدة، 11,653 بايت)، وxrefان من
  `.eh_frame_hdr`/`.eh_frame` (`INDIRECTION`/`DATA`).
- decompile لدالة الوحدة `FUN_00110e80` صُدّر (مقصوص عند 8,000 حرف
  في السكربت، فلا يبلغ منطقة MAKE_FUNCTION)؛ وdecompile مرشح
  `classify` لم يحدث لأنه ليس دالة عند Ghidra — فشل مسمى لا مخفي.
  ملحوظة صدق: المرشحون مُرّروا للسكربت من نتيجة pwntools؛ Ghidra
  أكّد xrefs وغياب الدوال، ولم يكتشف العناوين مستقلًا هنا.

## 4. REA 6.10.1 — اشتغل ✅ (الثمانية ظاهرة في decompile الوحدة)

```bash
source ~/workspace/tools/env.sh
timeout 120 rea doctor
timeout 420 rea inspect --provider ghidra \
  fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so
timeout 420 rea decompile --provider ghidra \
  fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so ram:0x1103b0
timeout 420 rea decompile --provider ghidra \
  fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so ram:0x110e80
timeout 420 rea decompile --provider ghidra --detail complete \
  fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so ram:0x110e80
```

- `rea doctor` exit 0، `healthy: true`
  ([`0.2.0-rea-doctor.txt`](artifacts/0.2.0-rea-doctor.txt)).
  `rea inspect` exit 0: `procedure_count: 653`، `string_count: 820`،
  `image_base: 0x100000`، `rea_version: 6.10.1`
  ([`0.2.0-rea-inspect.txt`](artifacts/0.2.0-rea-inspect.txt)).
  النسبة: 653 إجراء native مقابل 8 impl.
- **فشل حرفي موثّق**: decompile عنوان impl مباشرة
  (`ram:0x1103b0` = classify + image_base) خرج 1 بـ
  `No procedure exists at the requested address: ram:0x1103b0; Ghidra image base: 0x100000.`
  ([`0.2.0-rea-decompile-impl-classify.txt`](artifacts/0.2.0-rea-decompile-impl-classify.txt))
  — REA (عبر مزوّده Ghidra، مصرّح به) لا يملك إجراءً عند impl.
- decompile دالة الوحدة `ram:0x110e80` نجح؛ أول مرة أعاد ملخصًا فقط
  لأن الأدلة الكاملة 63,775 بايت فوق ميزانية 32,768
  ([`0.2.0-rea-decompile-module-impl.txt`](artifacts/0.2.0-rea-decompile-module-impl.txt))،
  وأُعيد بـ`--detail complete`
  ([`0.2.0-rea-decompile-module-impl-complete.txt`](artifacts/0.2.0-rea-decompile-module-impl-complete.txt)):
  فيه **8 نداءات** `FUN_00118d80(&LAB_0010ac50,...)`،
  `&LAB_00109210`، `&LAB_00109c40`، `&LAB_001103b0`، `&LAB_0010b510`،
  `&LAB_00113e80`، `&LAB_0010f430`، `&LAB_0010c9d0` — العناوين
  الثمانية نفسها وبالترتيب نفسه، وسيطًا أول. والوسيط الثالث
  (qualname) غير صفري في أول ثلاثة وصفر في الباقي، مطابقًا لكون
  أول ثلاث طرق `Calculator` والباقي دوال حرة.

## جدول اتفاق العناوين (module، offsets بلا image_base)

الترتيب والأسماء من ترتيب مواقع lea/نداءات `FUN_00118d80` مطابقًا
لترتيب `MAKE_FUNCTION_*` في C المولّد؛ العناوين من مخرجات الأدوات.
Ghidra/REA بعناوين +`0x100000`.

| # | دالة بايثون | impl | pwntools lea | Rizin axt | Ghidra xref | REA decompile |
|---|---|---|---|---|---|---|
| 1 | Calculator.__init__ | `0xac50` | ✅ `0x11609` | ✅ | ✅ DATA | ✅ `LAB_0010ac50` |
| 2 | Calculator.add | `0x9210` | ✅ `0x1168e` | ✅ | ✅ DATA | ✅ `LAB_00109210` |
| 3 | Calculator.describe | `0x9c40` | ✅ `0x11713` | ✅ | ✅ DATA | ✅ `LAB_00109c40` |
| 4 | classify | `0x103b0` | ✅ `0x11944` | ✅ | ✅ DATA | ✅ `LAB_001103b0` |
| 5 | total | `0xb510` | ✅ `0x119b1` | ✅ | ✅ DATA | ✅ `LAB_0010b510` |
| 6 | countdown | `0x13e80` | ✅ `0x11a1e` | ✅ | ✅ DATA | ✅ `LAB_00113e80` |
| 7 | safe_divide | `0xf430` | ✅ `0x11a8b` | ✅ | ✅ DATA | ✅ `LAB_0010f430` |
| 8 | main | `0xc9d0` | ✅ `0x11af8` | ✅ | ✅ DATA | ✅ `LAB_0010c9d0` |

## خلاصة 0.2.0

الأدوات الأربع تتفق على عناوين impl الثمانية وترتيبها، لكن بدرجات
إظهار مختلفة: pwntools اكتشفها مستقلًا بنمط lea (وstandalone أيضًا:
8 بالضبط)، وREA أظهرها كلها في decompile دالة الوحدة، وRizin وGhidra
أكّدا xrefs عند العناوين نفسها. في المقابل **لا أداة من
Rizin/Ghidra/REA تعدّ أي impl دالةً/إجراءً** (0/8: `afl` فارغ،
`impl_function=NONE` ‏8/8، و`No procedure exists` حرفيًا) لأن impls
لا تُنادى مباشرة و`function_table` غائب (dill-only). النسبة native
إلى بايثون: REA ‏653، Ghidra ‏504، Rizin ‏327 إجراء/دالة مقابل 8 impl
(+الوحدة). أي نسبة impl إلى دالة بايثون في الأداة نفسها يجب أن تُبنى
على نمط `lea rdi` + النداء المشترك (أو xrefs ‏`.eh_frame`)، لا على
جرد دوال الأدوات ولا على جدول مؤشرات غير موجود.

---

# جولة 0.3.0 — التكافؤ السلوكي: جسم الوحدة وmain وglobals وimports

التاريخ: 2026-12-20 (Asia/Aden). العيّنة الأساسية هذه الجولة هي
standalone (لأنها تحمل `__main__` ونداء `main` فعليًا):
`fixtures/build/standalone/sample_app.dist/sample_app.bin`
(4,619,968 B، SHA-256 `3dd4c986…fc2e8`)، مع module `.so`
(`94af9c1e…f36`) للمقارنة عند pwntools. الهدف: دالة جسم الوحدة،
`main`، عناوين impl، خانات/رموز globals، وimports ‏(`json`/`math`)،
واتفاق الأدوات أو اختلافها. كل رقم من مخرج محفوظ في
`artifacts/0.3.0-*`؛ ترتيب أسماء الدوال من ترتيب مواقع lea كما في
0.2.0. العناوين أدناه offsets بلا image_base ما لم يُذكر.

## 1. pwntools 4.15.0 — اشتغل ✅ (اكتشف impls وخانات globals مرشحة)

```bash
source ~/workspace/tools/env.sh
TERM=xterm timeout 180 ~/workspace/tools/venv-rea-pwntools/bin/python \
  docs/reports/artifacts/0.3.0-pwntools_probe.py \
  fixtures/build/standalone/sample_app.dist/sample_app.bin \
  fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so
```

المخرجات: [`0.3.0-pwntools.txt`](artifacts/0.3.0-pwntools.txt)،
السكربت: [`0.3.0-pwntools_probe.py`](artifacts/0.3.0-pwntools_probe.py)
(`pwn.ELF`: أقسام/رموز/PLT/بحث/مسح lea وrip-relative).

- standalone: `arch=amd64`، entry ‏`0x17b00`، `.text`
  ‏`0x14b90..0x69174`، `.bss` ‏`0x468640..0x474a18`، رموز 707،
  PLT ‏182. نمط `lea rdi` + النداء المشترك: مجموعة واحدة حجمها
  **8 بالضبط** (callee ‏`0x24e90`)، مواقع lea ‏`0x2aba6..0x2b11c`،
  impls بالترتيب: `0x1ea90, 0x1f2d0, 0x1fd90, 0x211e0, 0x2e500,
  0x25ca0, 0x26c90, 0x27c00` (الأخير `main`). التالية حجمها 6 و1.
- **لا رموز** فيها `json`/`math`/`PyInit`/`Calculator`/`GREETING`
  ‏(`NONE` حرفيًا) في standalone، ولا `json`/`math`/`Calculator`/
  `GREETING` في module (فيه `PyInit_sample_app 0x14ee0` فقط).
  رموز `main` في standalone هي `Py_Main 0x5f950` و
  `__libc_start_main` فقط — لا رمز لدالة `main` البايثونية.
  PLT الاستيراد: `PyImport_ImportModule 0x14940` وأخواتها فقط.
- globals: ‏2114 مرجع rip-relative إلى `.data`/`.bss` على 1225
  خانة متميزة (standalone) مقابل 1196/321 في module. أكثر خانة
  standalone: `0x46aa70` ‏(40 مرجعًا) ثم `0x468ca8` ‏(36)؛ وفي
  module: `0x611a0` ‏(42). الخانات بلا أسماء رمزية في الحالتين.
- بحث السلاسل: `json\0` عند `0x6b12e` و`0x45af0e`، `math\0` عند
  `0x45af14` فقط، `GREETING` عند `0x45af37`، `__main__\0` عند
  `0x6a0c9` وموضعين في منطقة الثوابت `0x45ac65/0x45ad2c`؛ أي
  أسماء globals/imports للوحدة داخل blob الثوابت (`.data`
  الضخم `0x7d000..0x468640`) لا في `.rodata` وحده. في module
  بالمقابل `json\0 0x54568`، `math\0 0x5456e`، `GREETING 0x54591`
  كلها في `.rodata`.

## 2. Rizin 0.9.1 — اشتغل ✅ (xrefs نعم، جسم الوحدة مدموج/بلا دالة)

```bash
source ~/workspace/tools/env.sh
rizin -v
rz-bin -I fixtures/build/standalone/sample_app.dist/sample_app.bin
rz-bin -i fixtures/build/standalone/sample_app.dist/sample_app.bin | grep -i import
rz-bin -s fixtures/build/standalone/sample_app.dist/sample_app.bin | grep -iE 'main|json|math|Calculator|GREETING'
timeout 300 rizin -q -e scr.color=0 -c 'aaa; echo AFL_COUNT; afl~?; \
  echo AFI_MODULE_LEA_SITE; afi @ 0x2aba6; echo AFI_MAIN_IMPL; afi @ 0x27c00; \
  echo AXT_MAIN_IMPL; axt @ 0x27c00; echo AXT_INIT_IMPL; axt @ 0x1ea90; \
  echo AFL_MAIN_IMPL; afl~0x00027c00; echo IZZ_JSON; izz~json; \
  echo IZZ_MATH; izz~math; echo IZZ_GREETING; izz~GREETING; \
  echo PD_MAIN_LEA; pd 16 @ 0x2b110; echo PD_MAIN_IMPL_HEAD; pd 10 @ 0x27c00; \
  echo AXT_GLOBALS_TOP; axt @ 0x46aa70; axt @ 0x468ca8' \
  fixtures/build/standalone/sample_app.dist/sample_app.bin
```

المخرجات: [`0.3.0-rizin-rz-bin.txt`](artifacts/0.3.0-rizin-rz-bin.txt)،
[`0.3.0-rizin-batch.txt`](artifacts/0.3.0-rizin-batch.txt).

- `rz-bin -I`: ‏`elf/x86/64/stripped true/canary true/nx true/
  relro full/pie true`. `rz-bin -i`: استيرادات `PyImport_*` فقط
  (لا `json`/`math`). `rz-bin -s`: ‏`Py_Main 0x5f950` و
  `imp.__libc_start_main` فقط من كلمات البحث.
- `aaa`: ‏**`afl~?` = 381 دالة**، مع 4 أخطاء حرفية
  `ERROR: Cannot peek memory without specifying an address (esil address: 0x000611b0)` وأخواتها.
- `axt @ 0x27c00` ‏(main impl): ‏`(nofunc) 0x2b11c [DATA] lea rdi, qword [0x00027c00]`
  — الموقع نفسه عند pwntools، لكن بلا دالة محيطة عند Rizin.
  و`pd @ 0x2b110` يظهر `lea rdi,[0x27c00]` ثم `call fcn.00024e90`
  (الcallee نفسه)، وبعده `mov rsi,[data.00468ca8]`.
  `pd @ 0x27c00`: رأس impl حقيقي (`endbr64; push rbp; …`) مع
  تعليق `DATA XREF from fcn.00025a70 @ +0x56ac` — أي Rizin يدمج
  منطقة جسم الوحدة في `fcn.00025a70` الضخمة بدل دالة وحدة نظيفة.
- **فشل مسمى**: `afi @ 0x2aba6` و`afi @ 0x27c00` و`afl~0x00027c00`
  كلها فارغة — لا دالة عند موقع lea ولا عند impl ‏`main`.
- `izz~json`/`izz~math`: ضجيج مكتبة قياسية مضمّنة (`json.scanner`
  عند `0x6b107`، قوائم وحدات CPython، `ajson`/`amath`/`aGREETING`
  في blob الثوابت عند `0x45af0d/0x45af13/0x45af36` ببادئة حرف
  واحد) — لا سلسلة نظيفة `json`/`math` للوحدة يميّزها Rizin وحده.
- `axt @ 0x468ca8`: عشرات المراجع، منها داخل منطقة الوحدة
  (`0x2a5f3..0x2b48a`) وداخل impl ‏`main` ‏(`0x27d63..0x285d4`)؛
  و`axt @ 0x46aa70` مراجع من `main` الـC ‏(`0x178ea`) ودوال أخرى
  — خانة عامة للمفسّر لا للوحدة على الأرجح (استنتاج من مواقع
  المراجع، لا اسم رمزي).

## 3. Ghidra 12.2 (analyzeHeadless) — اشتغل ✅ (جسم وحدة نظيف، impls ليست دوالًا)

```bash
source ~/workspace/tools/env.sh
mkdir -p /tmp/ghidra-scripts-0.3.0 /tmp/ghidra-proj-0.3.0
cp docs/reports/artifacts/0.3.0-ExportModuleMain.java.txt \
   /tmp/ghidra-scripts-0.3.0/ExportModuleMain.java
timeout 900 analyzeHeadless /tmp/ghidra-proj-0.3.0 nuitka_sample_030 \
  -import fixtures/build/standalone/sample_app.dist/sample_app.bin \
  -scriptPath /tmp/ghidra-scripts-0.3.0 \
  -postScript ExportModuleMain.java \
  "$PWD/docs/reports/artifacts/0.3.0-ghidra-module-main.txt" \
  2aba6:1ea90 2ac05:1f2d0 2ac64:1fd90 2af64:211e0 \
  2afd2:2e500 2b040:25ca0 2b0ae:26c90 2b11c:27c00 -deleteProject
```

المخرجات: [`0.3.0-ghidra-module-main.txt`](artifacts/0.3.0-ghidra-module-main.txt)،
السجل: [`0.3.0-ghidra-headless.log`](artifacts/0.3.0-ghidra-headless.log)
‏(`Import succeeded`، exit 0، تحليل تلقائي 230 ثانية).

- **588 دالة** غير خارجية، image_base ‏`0x100000`. جسم الوحدة دالة
  نظيفة: **`FUN_0012a5b0` عند offset ‏`0x2a5b0`، ‏6012 بايت** —
  كل مواقع lea الثمانية داخلها (`site_function` نفسه 8/8).
- لكل impl: ‏`impl_function=NONE` ‏(**8/8**، منها `main`
  ‏`0x27c00`) و`xref_count=3` (‏DATA من موقع lea داخل جسم
  الوحدة + xrefا `.eh_frame`) — النتيجة نفسها في module بجولة 0.2.0.
- globals: ‏`DAT_00568ca8` ‏(offset ‏`0x468ca8`) ‏38 مرجعًا،
  `DAT_0056aa70` ‏41، `DAT_005686a8` ‏43، `DAT_00568660` ‏37 —
  أسماء `DAT_*` مولّدة فقط، لا أسماء globals حقيقية. في decompile
  جسم الوحدة: `DAT_00568ca8 = *(undefined8 *)(param_2 + 4);` ثم
  يُمرَّر قاموسًا لنداءات التخزين — أي خانة قاموس الوحدة
  (استنتاج من الاستعمال). وخانات متسلسلة بفارق 8 بايت لأسماء
  الدوال: `DAT_00568c80` ‏(classify) … `DAT_00568ca0` ‏(main)،
  تسبق خانة القاموس مباشرة.
- رموز مطابقة: `Py_Main @ 0015f950` و`s_json.scanner/encoder/decoder`
  فقط (7 نتائج) — لا رمز `json`/`math`/`Calculator`/`GREETING`/
  `main` بايثوني. سلاسل معرّفة مطابقة: `__main__ @ 0016a0c9` و
  `aGREETING @ 0055af36` فقط؛ لا سلسلة معرّفة `json` أو `math`
  نظيفة (داخل blob ببادئة).
- decompile جسم الوحدة صُدّر (26,428 حرفًا؛ السكربت قصّ الوسط
  فظهرت في الذيل 5 نداءات `FUN_00124e90(&LAB_…)` من classify
  إلى main ‏`&LAB_00127c00`، والأولى ثلاث في الجزء المقصوص —
  حدّ سكربتي لا حدّ Ghidra، وREA أدناه أظهر الثمانية كاملة).

## 4. REA 6.10.1 — اشتغل ✅ بعد فشلين حرفيين موثّقين (decompile الوحدة كامل)

```bash
source ~/workspace/tools/env.sh
timeout 120 rea doctor
timeout 600 rea inspect --provider ghidra \
  fixtures/build/standalone/sample_app.dist/sample_app.bin
TMPDIR="$PWD/docs/reports/artifacts/.tmp-rea-0.3.0" \
REA_GHIDRA_STARTUP_TIMEOUT_MS=900000 timeout 1000 \
  rea decompile --provider ghidra --detail complete \
  fixtures/build/standalone/sample_app.dist/sample_app.bin ram:0x12a5b0
```

- `rea doctor` exit 0، `healthy: true`
  ([`0.3.0-rea-doctor.txt`](artifacts/0.3.0-rea-doctor.txt)).
- **فشل حرفي 1**: `rea inspect` على standalone خرج 1 بـ
  `code: provider_timeout` و
  `Ghidra did not finish importing and analyzing the target within its configured 330000 ms startup deadline (REA_GHIDRA_STARTUP_TIMEOUT_MS).`
  ([`0.3.0-rea-inspect.txt`](artifacts/0.3.0-rea-inspect.txt)).
  البديل الذي اقترحته الأداة نفسها: رفع
  `REA_GHIDRA_STARTUP_TIMEOUT_MS` — طُبّق في المحاولة التالية.
- **فشل حرفي 2**: أول `rea decompile` بالمهلة المرفوعة خرج 1 بـ
  `code: execution_failure` وسببه في التشخيص
  `Caused by: java.io.IOException: No space left on device`
  ‏(`/tmp` ‏tmpfs بحجم 512M امتلأ أثناء التحليل)
  ([`0.3.0-rea-decompile-module-failed-nospace.txt`](artifacts/0.3.0-rea-decompile-module-failed-nospace.txt)).
  البديل: `TMPDIR` على قرص المشروع — نجح.
- decompile جسم الوحدة `ram:0x12a5b0` نجح exit 0
  ([`0.3.0-rea-decompile-module.txt`](artifacts/0.3.0-rea-decompile-module.txt)،
  ‏31,851 B، `rea_version: 6.10.1`، مزوّده Ghidra مصرّح به):
  `FUN_0012a5b0` نفسه عند Ghidra المباشر، وفيه **8 نداءات**
  `FUN_00124e90(&LAB_0011ea90, …)` حتى `&LAB_00127c00` بالترتيب
  نفسه عند pwntools. وأظهر ما لم تُظهره الأدوات الأخرى:
  - `DAT_00568ca8` قاموس الوحدة و`DAT_00568ab8 = param_2` خانة
    الوحدة نفسها؛ وسلسلة `"__main__"` في رأس الدالة.
  - **imports عبر `__import__` لا PLT**: نداءان
    `FUN_0014d200(param_1,DAT_0056a898,&local_68)` حيث
    `DAT_0056a898 = FUN_00168a80("__import__")`، وخانتا الاسم
    `DAT_00568bd8` ثم `DAT_00568be0`، ونتيجتاهما تُخزّنان في
    قاموس الوحدة بالخانتين نفسيهما — أي `import json` ثم
    `import math` بترتيب المصدر (الأسماء نفسها في blob الثوابت،
    لا سلاسل نظيفة في decompile).
  - تخزين globals بالترتيب في خانات متسلسلة `DAT_00568bd8…ca0`
    ‏(imports، ثم الثوابت، ثم `Calculator` عند `c68`، والدوال
    `c80…ca0` و`main` عند `ca0`).
  - بعد إنشاء `main`: بحثها في قاموس الوحدة
    (`FUN_00121c40(DAT_00568ca8,DAT_00568ca0)`) ثم نداؤها
    (`FUN_001419f0(param_1,lVar7)`) **دون أي مقارنة
    `__name__ == "__main__"` ظاهرة في decompile** — في standalone
    نداء `main` غير مشروط ظاهريًا (ملاحظة decompile، تخدم
    التكافؤ: لا حارس يُسترجع هنا).

## جدول اتفاق العناوين (standalone، offsets بلا image_base)

| # | دالة بايثون | impl | pwntools lea | Rizin axt | Ghidra xref | REA decompile |
|---|---|---|---|---|---|---|
| 1 | Calculator.__init__ | `0x1ea90` | ✅ `0x2aba6` | ✅ (nofunc) | ✅ DATA | ✅ `LAB_0011ea90` |
| 2 | Calculator.add | `0x1f2d0` | ✅ `0x2ac05` | — لم يُفحص | ✅ DATA | ✅ `LAB_0011f2d0` |
| 3 | Calculator.describe | `0x1fd90` | ✅ `0x2ac64` | — لم يُفحص | ✅ DATA | ✅ `LAB_0011fd90` |
| 4 | classify | `0x211e0` | ✅ `0x2af64` | — لم يُفحص | ✅ DATA | ✅ `LAB_001211e0` |
| 5 | total | `0x2e500` | ✅ `0x2afd2` | — لم يُفحص | ✅ DATA | ✅ `LAB_0012e500` |
| 6 | countdown | `0x25ca0` | ✅ `0x2b040` | — لم يُفحص | ✅ DATA | ✅ `LAB_00125ca0` |
| 7 | safe_divide | `0x26c90` | ✅ `0x2b0ae` | — لم يُفحص | ✅ DATA | ✅ `LAB_00126c90` |
| 8 | main | `0x27c00` | ✅ `0x2b11c` | ✅ (nofunc) | ✅ DATA | ✅ `LAB_00127c00` |

جسم الوحدة: Ghidra وREA متفقان (`FUN_0012a5b0`، offset ‏`0x2a5b0`،
‏6012 بايت عند Ghidra)؛ Rizin يدمجه في `fcn.00025a70` ومواقع lea
عنده `(nofunc)`؛ pwntools لا يسمّي دالة محيطة (مسح نمط فقط).
عدد الدوال native: Ghidra ‏588 مقابل Rizin ‏381 (تعريفان مختلفان؛
REA inspect لم يكتمل على standalone بسبب المهلة أعلاه فلا رقم له
هذه الجولة).

## خلاصة 0.3.0

الأدوات الأربع تتفق على عناوين impl الثمانية وترتيبها في
standalone كما اتفقت في module، و`main` impl عند `0x27c00`
يُنشأ آخرًا في جسم الوحدة `0x2a5b0` ثم يُبحث في قاموس الوحدة
‏(خانة `0x468ca8`) ويُنادى دون حارس `__name__` ظاهر. لكن
**لا أداة تعطي أسماء globals/imports رمزيًا**: لا رموز
`json`/`math`/`GREETING`/`Calculator` في أي أداة، والأسماء داخل
blob الثوابت ببادئة حرف (`ajson`/`amath`/`aGREETING`)، والخانات
`DAT_*`/`data.*` مولّدة — الربط بين خانة واسم يجب أن يأتي من
الثوابت وترتيب التخزين في جسم الوحدة (خانات متسلسلة
`0x468bd8…0x468ca0`) لا من جداول الرموز. وimports ليست نداءات
PLT ‏(`PyImport_ImportModule` موجود لكن غير مستعمل هنا) بل
`__import__` مرتين. حدود مسماة: impls ليست دوالًا عند
Rizin/Ghidra ‏(0/8)، Rizin يدمج جسم الوحدة ويخطئ ESIL ‏4 مرات،
وREA على standalone يحتاج مهلة بدء >330 ثانية و`TMPDIR` واسعًا
(فشلاه الحرفيان موثّقان أعلاه مع بديليهما الناجحين).

---

# جولة 1.0.0 — معماريات متعددة: x86_64 Nuitka + aarch64/arm32 ELF حقيقي

التاريخ: 2026-12-20 (Asia/Aden). لا توجد عيّنة Nuitka غير x86_64 في
`fixtures/build` (فحص `file` على كل `*.bin`/`*.so`: كلها x86-64)،
فبُني ملفا ELF حقيقيان من مصدر واحد
([`artifacts/1.0.0-arch-sample.c`](artifacts/1.0.0-arch-sample.c):
دوال `main/greet_arabic/greet_english/classify_value/total_upto`
وسترنجات عربية/إنجليزية). **حدّ الإثبات صريح: عيّنتا aarch64/arm32
ليستا Nuitka، وفيهما رموز (غير stripped)**، فتثبتان تشغيل الأدوات
واتفاقها على المعمارية/العناوين/السترنجات فقط، ولا تثبتان شيئًا عن
ثوابت Nuitka أو impl على ARM. كل رقم أدناه من مخرج محفوظ في
`artifacts/1.0.0-*`، والعناوين offsets بلا image_base ما لم يُذكر.

| العيّنة | الحجم | SHA-256 |
|---|---|---|
| `fixtures/build/standalone/sample_app.dist/sample_app.bin` (Nuitka x86_64 stripped) | 4,619,968 B | `3dd4c986004126803b64c178b5695487089296b9062b9dd24d7fb681b54fc2e8` |
| `artifacts/1.0.0-arch-aarch64.elf` (`aarch64-linux-gnu-gcc` 13.3.0 `-O2`) | 70,592 B | `180ebc39e9c26a8d0dccb816127a14c28947bd97878e69f352ee7d82c53f2cc7` |
| `artifacts/1.0.0-arch-arm32.elf` (NDK r27d `armv7a-linux-androideabi21-clang` 18.0.4 `-O2`) | 4,940 B | `0b9a53ee25ecaaad59a881432e666e465b4aa1990e63c7fb65309e8fceed340d` |

أوامر البناء ومخرجات `file`:
[`artifacts/1.0.0-arch-build.txt`](artifacts/1.0.0-arch-build.txt).

## 1. pwntools 4.15.0 — اشتغل ✅ على الثلاث

```bash
TERM=xterm timeout 180 ~/workspace/tools/venv-rea-pwntools/bin/python \
  docs/reports/artifacts/1.0.0-pwntools_probe.py \
  fixtures/build/standalone/sample_app.dist/sample_app.bin \
  docs/reports/artifacts/1.0.0-arch-aarch64.elf \
  docs/reports/artifacts/1.0.0-arch-arm32.elf
```

المخرجات: [`1.0.0-pwntools.txt`](artifacts/1.0.0-pwntools.txt)،
السكربت: [`1.0.0-pwntools_probe.py`](artifacts/1.0.0-pwntools_probe.py).

- x86_64: `arch=amd64`، entry ‏`0x17b00`، `.text`
  ‏`0x14b90..0x69174`، رموز 707، PLT ‏182، `Py_Main 0x5f950`،
  بحث «مرحباً» عند `0x45af1a` (داخل blob الثوابت)، `Calculator`
  ‏8 مواضع أولها `0x45ad59`.
- aarch64: `arch=aarch64 bits=64`، entry ‏`0x7c0`،
  `main 0x700`، `greet_arabic 0x8e0`، `greet_english 0x8f0`،
  `classify_value 0x900`، `total_upto 0x930`، «مرحباً» `0x980`،
  السترنج الإنجليزي `0x9c8`، «سالب» `0x9f0`.
- arm32: `arch=arm bits=32 os=android`، entry ‏`0x1494`،
  `main 0x1608`، `greet_arabic 0x1580`، `greet_english 0x1590`،
  `classify_value 0x15a0`، `total_upto 0x15d8`، «مرحباً» `0x408`،
  الإنجليزي `0x45c`.

## 2. Rizin 0.9.1 — اشتغل ✅ على الثلاث

```bash
source ~/workspace/tools/env.sh
rizin -v
rz-bin -I/-s/-i <كل عيّنة>
timeout 300 rizin -q -e scr.color=0 -c 'aaa; afl~?; izz~?; axt @ 0x27c00; ...' \
  fixtures/build/standalone/sample_app.dist/sample_app.bin
timeout 120 rizin -q -e scr.color=0 -c 'aaa; afl~?; afl~greet; izz~?; izz~architecture; pd 4 @ <greet_arabic>; axt @ <greet_arabic>' \
  docs/reports/artifacts/1.0.0-arch-{aarch64,arm32}.elf
```

المخرجات: [`1.0.0-rizin-rz-bin.txt`](artifacts/1.0.0-rizin-rz-bin.txt)،
[`1.0.0-rizin-batch.txt`](artifacts/1.0.0-rizin-batch.txt).

- x86_64: `elf/x86/64/stripped true/canary true/nx true/relro full`،
  `Py_Main 0x5f950`، `afl~?` = **381**، `izz~?` = **64115**،
  `axt @ 0x27c00` ‏(main impl) =
  `(nofunc) 0x2b11c [DATA] lea rdi, qword [0x00027c00]`،
  و`afl~0x00027c00` فارغ (impl ليست دالة عنده، كما في 0.2.0/0.3.0).
  `izz~Calculator` يعطي `aCalculator` عند `0x45ad58` — بايت واحد
  قبل موضع pwntools ‏`0x45ad59` (بادئة blob). و4 أخطاء حرفية
  `ERROR: Cannot peek memory without specifying an address (esil address: 0x000611b0)` وأخواتها.
- aarch64: `arch arm/bits 64/machine ARM aarch64/stripped false`،
  الرموز بالعناوين نفسها عند pwntools ‏(`main 0x700` …
  `greet_arabic 0x8e0`)، `afl~?` = **22**، `izz~?` = **99**،
  السترنج الإنجليزي عند `0x9c8`، `pd @ 0x8e0` يظهر
  `adrp/add x0, 0x980` (السترنج العربي)، و`axt` =
  `main 0x714 [CALL] bl sym.greet_arabic`. تحذير حرفي متكرر 3 مرات:
  `WARNING: Neither hash nor gnu_hash exist. Falling back to heuristics for deducing the number of dynamic symbols...`
- arm32: `arch arm/bits 32/machine ARM/os android/stripped false`،
  الرموز نفسها (`main 0x1608`، `greet_arabic 0x1580` …)،
  `afl~?` = **16**، `izz~?` = **105**، الإنجليزي عند `0x45c`،
  `pd @ 0x1580` يصل إلى `0x408` (العربي)، و`axt` =
  `main 0x1618 [CALL] bl sym.greet_arabic`.

## 3. Ghidra 12.2 (analyzeHeadless) — اشتغل ✅ على الثلاث

```bash
source ~/workspace/tools/env.sh
mkdir -p /tmp/ghidra-scripts-1.0.0
cp docs/reports/artifacts/1.0.0-ExportArch.java.txt /tmp/ghidra-scripts-1.0.0/ExportArch.java
timeout 900 analyzeHeadless /tmp/ghidra-proj-1.0.0-x86 nuitka_standalone_100 \
  -import fixtures/build/standalone/sample_app.dist/sample_app.bin \
  -scriptPath /tmp/ghidra-scripts-1.0.0 -postScript ExportArch.java \
  "$PWD/docs/reports/artifacts/1.0.0-ghidra-x86_64.txt" \
  name:FUN_0012a5b0 name:Py_Main xref:27c00 xref:1ea90 \
  lab:1ea90 lab:1f2d0 lab:1fd90 lab:211e0 lab:2e500 lab:25ca0 lab:26c90 lab:27c00 -deleteProject
timeout 300 analyzeHeadless /tmp/ghidra-proj-1.0.0-{aarch64,arm32} arch_{aarch64,arm32} \
  -import docs/reports/artifacts/1.0.0-arch-{aarch64,arm32}.elf \
  -scriptPath /tmp/ghidra-scripts-1.0.0 -postScript ExportArch.java \
  "$PWD/docs/reports/artifacts/1.0.0-ghidra-{aarch64,arm32}.txt" \
  name:main name:greet_arabic name:classify_value -deleteProject
```

السكربت: [`1.0.0-ExportArch.java.txt`](artifacts/1.0.0-ExportArch.java.txt)؛
المخرجات: [`1.0.0-ghidra-x86_64.txt`](artifacts/1.0.0-ghidra-x86_64.txt)،
[`1.0.0-ghidra-aarch64.txt`](artifacts/1.0.0-ghidra-aarch64.txt)،
[`1.0.0-ghidra-arm32.txt`](artifacts/1.0.0-ghidra-arm32.txt)
(والسجلات `1.0.0-ghidra-*.log`، كلها `Import succeeded` exit 0).

- x86_64: `language=x86:LE:64:default`، **588** دالة غير خارجية،
  جسم الوحدة `FUN_0012a5b0` offset ‏`0x2a5b0` ‏6012 بايت،
  `Py_Main` offset ‏`0x5f950`. لكلٍّ من impl ‏`main 0x27c00`
  و`Calculator.__init__ 0x1ea90`: ‏`function_at=NONE` و
  `xref_count=3` (‏DATA من موقع lea داخل جسم الوحدة + xrefا
  `.eh_frame`). وفي decompile جسم الوحدة (26,428 حرفًا) مرجع
  `LAB_*` واحد لكل impl من الثمانية (**8/8**). السترنجات
  المعرّفة المطابقة للعلامات 21، منها `__main__` عند `0x6a0c9`
  و`a__main__` عند `0x45ac64`؛ لا سترنج معرّف `Calculator` أو عربي
  في القائمة (داخل blob ببادئة).
- aarch64: `language=AARCH64:LE:64:v8A`، **30** دالة،
  `main` offset ‏`0x700` ‏144 بايت، `greet_arabic 0x8e0`،
  `classify_value 0x900` — العناوين نفسها عند pwntools/Rizin.
  decompile ‏`main` ينادي `greet_arabic/greet_english/
  classify_value/total_upto`، و`greet_arabic` يعيد
  `&DAT_00100980` (‏`0x980` = موضع «مرحباً» عند pwntools).
  السترنج المعرّف المطابق الوحيد هو الإنجليزي عند `0x9c8`؛
  العربي غير معرّف سترنجًا عند Ghidra رغم وجوده بايتاتٍ.
- arm32: `language=ARM:LE:32:v8`، image_base ‏`0x10000`،
  **19** دالة، `main 0x1608` ‏136 بايت، `greet_arabic 0x1580`،
  `classify_value 0x15a0`. decompile ‏`main` كامل بالنداءات
  نفسها، والإنجليزي معرّف عند `0x45c`، والعربي غير معرّف
  سترنجًا (يظهر حساب `DAT_*` في decompile ‏`greet_arabic`).

## 4. REA 6.10.1 — اشتغل ✅ على الثلاث (inspect)؛ decompile ‏x86_64 فشل حرفيًا هذه الجولة

```bash
source ~/workspace/tools/env.sh
rea --version            # 6.10.1
timeout 120 rea doctor   # healthy: true
# aarch64/arm32 (بعد الفشل الأول أدناه):
env -u REA_GHIDRA_NATIVEAOT_JAR TMPDIR="$PWD/docs/reports/artifacts/.tmp-rea-1.0.0" \
  timeout 600 rea inspect --provider ghidra docs/reports/artifacts/1.0.0-arch-{aarch64,arm32}.elf
env -u REA_GHIDRA_NATIVEAOT_JAR TMPDIR="$PWD/docs/reports/artifacts/.tmp-rea-1.0.0" \
  timeout 600 rea decompile --provider ghidra docs/reports/artifacts/1.0.0-arch-{aarch64,arm32}.elf greet_arabic
# x86_64 standalone:
TMPDIR="$PWD/docs/reports/artifacts/.tmp-rea-1.0.0" REA_GHIDRA_STARTUP_TIMEOUT_MS=900000 \
  timeout 1200 rea inspect --provider ghidra fixtures/build/standalone/sample_app.dist/sample_app.bin
TMPDIR="$PWD/docs/reports/artifacts/.tmp-rea-1.0.0" REA_GHIDRA_STARTUP_TIMEOUT_MS=900000 \
  timeout 1200 rea decompile --provider ghidra --detail complete \
  fixtures/build/standalone/sample_app.dist/sample_app.bin ram:0x12a5b0   # فشل، انظر أدناه
```

- `rea doctor` exit 0، `healthy: true`
  ([`1.0.0-rea-doctor.txt`](artifacts/1.0.0-rea-doctor.txt)).
  ملحوظة صدق: مزوّد REA هنا Ghidra، مصرّح به في المخرجات،
  والتشغيل عبر REA نفسه منفصلًا عن Ghidra المباشر في القسم 3.
- **فشل حرفي 1 (aarch64/arm32)**: أول inspect/decompile خرج 1 بـ
  `code: capability_unavailable` ورسالة
  `NativeAOT recovery requires an x86-64 ELF or native PE target on Linux; ... omit REA_GHIDRA_NATIVEAOT_JAR for ordinary native analysis.`
  لأن `env.sh` يضبط `REA_GHIDRA_NATIVEAOT_JAR`
  ([`1.0.0-rea-inspect-aarch64.txt`](artifacts/1.0.0-rea-inspect-aarch64.txt)،
  [`1.0.0-rea-inspect-arm32.txt`](artifacts/1.0.0-rea-inspect-arm32.txt)
  ونظيرا decompile). البديل من رسالة الأداة نفسها: إلغاء المتغير.
- **فشل حرفي 2**: إعادة المحاولة بلا المتغير فشلت بـ
  `ENOSPC: no space left on device, write` و
  `failure_message: Ghidra target snapshot failed admission`
  (‏`/tmp` tmpfs ‏512M امتلأ من عمل متوازٍ؛ ملفات `-retry` و
  `-retry2` للaarch64). البديل: `TMPDIR` على قرص المشروع +
  إعادة بعد تحرّر `/tmp`.
- aarch64 نجح أخيرًا
  ([`1.0.0-rea-inspect-aarch64-retry3.txt`](artifacts/1.0.0-rea-inspect-aarch64-retry3.txt)،
  [`1.0.0-rea-decompile-aarch64-retry3.txt`](artifacts/1.0.0-rea-decompile-aarch64-retry3.txt)):
  `architecture: arm64`، `procedure_count: 39`،
  `string_count: 92`، image_base ‏`0x100000`، وdecompile
  ‏`greet_arabic` يعيد `&DAT_00100980` — مطابق Ghidra المباشر
  وموضع «مرحباً» عند pwntools ‏(`0x980`).
- arm32 نجح
  ([`1.0.0-rea-inspect-arm32-retry2.txt`](artifacts/1.0.0-rea-inspect-arm32-retry2.txt)،
  [`1.0.0-rea-decompile-arm32-retry2.txt`](artifacts/1.0.0-rea-decompile-arm32-retry2.txt)):
  `architecture: arm`، `procedure_count: 24`،
  `string_count: 97`، image_base ‏`0x10000`، وdecompile
  ‏`greet_arabic` يعيد `&DAT_00010408` (offset ‏`0x408` =
  موضع «مرحباً» عند pwntools/Rizin).
- x86_64 inspect نجح
  ([`1.0.0-rea-inspect-x86_64.txt`](artifacts/1.0.0-rea-inspect-x86_64.txt)):
  `architecture: x86_64`، **`procedure_count: 775`**،
  **`string_count: 5072`**، image_base ‏`0x100000`، exit 0 —
  أول مرة يكتمل inspect على standalone (في 0.3.0 انتهت مهلته).
  قبله قُتلت سلسلة الأوامر بـ SIGTERM أثناء inspect بلا مخرج
  ([`1.0.0-rea-inspect-x86_64-killed.txt`](artifacts/1.0.0-rea-inspect-x86_64-killed.txt))
  وأُعيد منفصلًا فنجح.
- **فشل حرفي 3 (decompile ‏x86_64)**: لم ينجح هذه الجولة رغم
  4 محاولات: الأولى
  `failure_message: Ghidra exited before bridge startup` مع
  `java.io.IOException: No space left on device` في التشخيص
  ([`1.0.0-rea-decompile-x86_64-failed-nospace.txt`](artifacts/1.0.0-rea-decompile-x86_64-failed-nospace.txt))؛
  والثانية بـ`ram:0x12a5b0` أعادت
  `No procedure exists at the requested address: ram:0x12a5b0; Ghidra image base: 0x100000.`
  ([`1.0.0-rea-decompile-x86_64-failed-noproc.txt`](artifacts/1.0.0-rea-decompile-x86_64-failed-noproc.txt))؛
  والثالثة والرابعة بالبديل الذي اقترحته الأداة
  (`--file-offset=0x2a5b0`) فشلتا بـ
  `Ghidra exited before bridge startup` مع ENOSPC
  ([`1.0.0-rea-decompile-x86_64-failed-bridge.txt`](artifacts/1.0.0-rea-decompile-x86_64-failed-bridge.txt)،
  [`1.0.0-rea-decompile-x86_64-failed-bridge2.txt`](artifacts/1.0.0-rea-decompile-x86_64-failed-bridge2.txt)).
  البديل المثبت: inspect ‏REA نجح على العيّنة نفسها، وdecompile
  جسم الوحدة نجح عبر Ghidra المباشر (القسم 3، 8/8 LAB) وعبر REA
  على العيّنة نفسها في جولة 0.3.0، وdecompile ‏REA نجح هذه
  الجولة على aarch64/arm32. السبب الظاهر ضغط `/tmp` من عمل
  متوازٍ، لا حدّ معمارية.

## اتفاق/اختلاف الأدوات (1.0.0)

| العيّنة | REA إجراءات/سترنجات | Ghidra دوال | Rizin دوال/سترنجات | pwntools رموز/PLT |
|---|---|---|---|---|
| x86_64 Nuitka standalone | 775 / 5072 | 588 | 381 / 64115 | 707 / 182 |
| aarch64 ELF | 39 / 92 | 30 | 22 / 99 | 70 / 8 |
| arm32 ELF | 24 / 97 | 19 | 16 / 105 | 49 / 6 |

- **اتفاق العناوين تام** حيث توجد رموز: `main/greet_arabic/
  classify_value` بالoffsets نفسها عند pwntools وRizin وGhidra
  في aarch64 ‏(`0x700/0x8e0/0x900`) وarm32
  ‏(`0x1608/0x1580/0x15a0`)، و`Py_Main 0x5f950` عند الثلاثة في
  x86_64، ومواضع السترنج العربي/الإنجليزي متطابقة
  (‏aarch64: ‏`0x980/0x9c8`، arm32: ‏`0x408/0x45c`).
- **أعداد الدوال/السترنجات مختلفة بتعريفات مختلفة** في كل
  عيّنة (REA الأعلى إجراءاتٍ، ثم Ghidra، ثم Rizin؛ و`izz`
  عند Rizin الأعلى سترنجاتٍ بفارق ضخم في x86_64) — لا رقم
  منها «عدد دوال بايثون».
- **السترنج العربي**: pwntools/Rizin يجدان بايتاته وموضعه في
  الثلاث، وGhidra/REA يصلان إليه عنوانًا (`DAT_*`) لكن لا
  يعرّفانه سترنجًا في aarch64/arm32، وفي x86_64 داخل blob
  الثوابت ببادئة (`aCalculator`/`a__main__`).
- **impls ‏Nuitka**: ما زالت ليست دوالًا عند Rizin/Ghidra
  ‏(0/2 مفحوصة هذه الجولة: `afl` فارغ، `function_at=NONE`)،
  لكن xrefs ‏lea ومراجع `LAB_*` الثمانية في decompile جسم
  الوحدة عند Ghidra متفق عليها.

## خلاصة 1.0.0

الأدوات الأربع المسماة اشتغلت كلها بنفسها على عيّنة Nuitka
x86_64 الحقيقية (standalone) وعلى ELF حقيقي aarch64 وarm32
(ليسا Nuitka، برموز — حدّ مصرّح به): pwntools 4.15.0 وRizin
0.9.1 وGhidra 12.2 نجحت على الثلاث بلا فشل أداة (تحذيرات/أخطاء
ESIL وhash حرفية موثّقة)، وREA 6.10.1 نجح inspect على الثلاث
وdecompile على aarch64/arm32 بعد إلغاء
`REA_GHIDRA_NATIVEAOT_JAR` و`TMPDIR` على القرص، وفشل decompile
‏x86_64 حرفيًا 4 مرات (ENOSPC/bridge و`No procedure exists`)
مع بدائله المثبتة أعلاه. اتفاق العناوين/السترنجات تام حيث
توجد رموز، وأعداد الدوال مختلفة التعريف دائمًا.
