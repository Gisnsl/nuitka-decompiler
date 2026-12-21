<p align="center">
  <img src="https://raw.githubusercontent.com/Gisnsl/nuitka-decompiler/main/docs/assets/banner.svg" alt="nuitka-decompiler — recover readable Python from Nuitka-compiled binaries" width="100%">
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/Gisnsl/nuitka-decompiler/main/docs/assets/icon.svg" alt="nuitka-decompiler icon" width="96" height="96">
</p>

<h1 align="center">nuitka-decompiler</h1>

<p align="center">
  Recover readable Python modules, constants and program structure from
  binaries compiled with <a href="https://nuitka.net/">Nuitka</a> —
  standalone executables, onefile executables, and compiled extension
  modules (<code>.so</code> / <code>.pyd</code>).
</p>

<p align="center">
  <a href="https://github.com/Gisnsl/nuitka-decompiler">github.com/Gisnsl/nuitka-decompiler</a>
</p>

Nuitka translates Python to C and compiles it to native code, so there is
no original source and usually no complete bytecode to simply disassemble.
This tool combines several recovery strategies — embedded constants,
embedded bytecode where present, onefile payload unpacking, and native-code
analysis/lifting — and reconstructs the closest readable Python it can,
with an honest report of what was found and what failed.

> **Honest limits up front:** this is behavioural/readable recovery, not
> 100% literal source recovery. Comments are gone for good, some local
> variable names cannot be recovered, and heavily optimised or stripped
> binaries will yield partial results. Measured numbers and their limits
> are in [Measured results (1.0.0)](#measured-results-100) and
> [Limitations](#limitations).

## Installation

Requires Python 3.9 or newer. The core tool uses only the standard
library — no required dependencies — so it also runs in Termux/Android.

```bash
pip install nuitka-decompiler
```

From a source checkout of
[the project](https://github.com/Gisnsl/nuitka-decompiler):

```bash
git clone https://github.com/Gisnsl/nuitka-decompiler
cd nuitka-decompiler
pip install .
```

Optional extra for onefile payloads (zstandard decompression; Python
3.14+ standard library, system libzstd and the zstd CLI are automatic
fallbacks when it is absent):

```bash
pip install "nuitka-decompiler[onefile]"
```

Check what optional libraries are available at any time:

```bash
nuitka-decompiler --check-libraries
```

## Usage

```bash
nuitka-decompiler -i <input> -o <output_dir>
```

Examples:

```bash
# Standalone executable
nuitka-decompiler -i ./my_app -o ./recovered

# Onefile executable (payload is unpacked, then the main program analysed)
nuitka-decompiler -i ./my_app.exe -o ./recovered

# Compiled extension module
nuitka-decompiler -i ./my_module.cpython-312-x86_64-linux-gnu.so -o ./recovered

# Default output directory (./nuitka-decompiled) and quiet progress
nuitka-decompiler -i ./my_app --quiet

# Use 4 CPU cores for speed (see below)
nuitka-decompiler -i ./my_app -o ./recovered -j 4

# Version / help / optional-library check
nuitka-decompiler --version
nuitka-decompiler --help
nuitka-decompiler --check-libraries
```

Options:

| Option | Description |
|---|---|
| `-i`, `--input <input>` | Compiled Nuitka binary to decompile (required) |
| `-o`, `--output <output_dir>` | Output directory (default: `./nuitka-decompiled`) |
| `-j <n>`, `--j <n>`, `-jobs <n>`, `--jobs <n>` | CPU cores / worker processes to use for speed (also `-j4`, `--jobs=4`; default `min(4, cpu count)`, `1` = sequential) |
| `--progress` | Force the pip-style progress bar on stderr (percent, stage, ETA) |
| `--no-progress` | Disable the progress bar (plain stage lines on stderr) |
| `-q`, `--quiet` | Suppress progress output on stderr |
| `--stage-timeout <seconds>` | Deadline per analysis stage (default: 600; `0` disables) |
| `--check-libraries` | Report optional library availability and exit |
| `--version` | Print `nuitka-decompiler 1.0.1` and exit |
| `--help` | Show help and exit |

Exit codes: `0` = analysis completed (warnings may still be reported),
`1` = pipeline failure, `2` = usage error or rejected input. A `.py`
source file, a missing file, or an empty file is rejected with a clear
message and no fake output. A binary that does not look like Nuitka is
analysed as far as possible with a warning recorded in the report.

## Speed: use more cores with `-j`

`-j <n>` sets how many CPU cores (worker processes) to use — all of
`-j 4`, `--j 4`, `-jobs 4`, `--jobs 4`, `-j4` and `--jobs=4` work.
Independent stages run in parallel processes; output files are
byte-identical for any value. Default is `min(4, cpu count)`;
`-j 1` is fully sequential.

```bash
nuitka-decompiler -i ./my_app -o ./recovered -j 4
```

Progress is a pip-style bar (percent, current stage, ETA) on stderr
when it is a terminal. Force it with `--progress`, disable it with
`--no-progress`, or silence everything with `--quiet`. A summary
(modules, functions, constants, output and report paths, warnings and
named stage errors) is printed to stdout at the end; progress never
pollutes stdout or the output files.

## What it recovers

Depending on how the binary was built (standalone vs. onefile vs. module,
optimisation level, stripped or not), the tool aims to recover:

- **Module structure** — the set of compiled Python modules and their names.
- **Constants** — strings, numbers, tuples and other literal values from
  Nuitka's embedded constants blob, attributed to their modules where possible.
- **Embedded bytecode** — modules Nuitka shipped as bytecode instead of
  compiling to C, extracted and decompiled to `.py` with the vendored
  [py-cdec](https://github.com/Gisnsl/py-cdec) (MIT, © Ahmed Al-Hrani);
  files whose recovered source does not compile are named with their
  syntax error and kept as `.pyc` fallback, never hidden.
- **Functions and structure** — function boundaries, names and call
  relationships from native-code analysis, lifted toward Python-level
  constructs.
- **Function bodies** — native implementation functions are attributed
  to Python functions (creation-site `lea` + shared `Nuitka_Function_New`
  call, constants-slot evidence) and lifted to Python statements with a
  built-in x86-64 decoder (standard library only). Complete bodies are
  emitted as code; partial bodies are labelled, with unknown constructs
  raising explicitly via `__nuitka_unknown__`.
- **Readable Python source** — one reconstructed `.py` file per recovered
  module, approximating the original logic.
- **All strings, complete** — every string in the constants blob
  (values, dict keys/values at any depth, code-record names) plus
  native strings extracted as UTF-8/UTF-16LE/UTF-16BE/ASCII are
  inventoried in `strings.json` / `strings.md`, with separate counts
  for "appears in recovered source" and "appears in the strings
  report", classified by script (Arabic/English/other) and encoding.
- **Architectures and formats** — ELF32/ELF64, PE32/PE32+
  (`.exe`/`.dll`/`.pyd`) and Mach-O (including fat) across x86_64,
  x86, aarch64 and arm32: detection, sections, symbols, imports/IAT,
  relocations, constants-blob location and call-pattern lifting.
  Function-body recovery runs on x86-64, aarch64, arm32 and x86-32
  through a shared body IR (see measured results for per-architecture
  numbers and proof limits).
- **Reports** — machine-readable `report.json` and human-readable
  `report.md` describing the format detection, each stage's outcome,
  counts, warnings and every named failure.

## Output structure

```text
<output_dir>/
├── __main__.py            # reconstructed modules (package dirs preserved)
├── my_package/
│   └── helpers.py
├── bytecode/              # extracted embedded bytecode, when present
├── bytecode_source/       # .pyc decompiled to .py by vendored py-cdec
├── onefile/               # unpacked onefile payload, when present
├── strings.json           # complete strings inventory (blob + native)
├── strings.md             # human-readable strings report
├── report.json            # full machine-readable report
└── report.md              # human-readable summary report
```

## How it works

The pipeline runs eleven stages, each isolated with its own deadline so a
failure or timeout in one stage is recorded by name and never aborts the
rest:

1. **Detect** — file format (ELF/PE/Mach-O), architecture, bitness,
   Nuitka evidence, onefile marker, embedded Python version.
2. **Onefile** — parse and unpack the compressed payload when present,
   then analyse the extracted main program.
3. **Constants** — locate and parse Nuitka's constants blob.
4. **Bytecode** — extract embedded bytecode modules.
5. **Bytecode source** — decompile extracted `.pyc` to `.py` with the
   vendored py-cdec, measuring how many recovered files compile.
6. **Native** — analyse native code (functions, calls, references).
7. **Lift** — lift native functions toward Python-level structure.
8. **Attribute** — attribute native implementation functions to Python
   functions with named evidence and confidence.
9. **Bodies** — recover function bodies from attributed native code.
10. **Reconstruct** — rebuild readable Python modules and write `.py` files.
11. **Report** — write `report.json` and `report.md`.

Architecture and design notes live in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Measured results (1.0.0)

Measured with `tools/measure.py` on six fixture programs compiled by
us with Nuitka 4.4.4 / CPython 3.12 (x86_64 Linux), each in module,
standalone and onefile mode — eighteen binaries total. Full data:
[docs/reports/measure-1.0.0.json](docs/reports/measure-1.0.0.json),
summary in [docs/reports/REPORT-1.0.0.md](docs/reports/REPORT-1.0.0.md).

| Layer | Measured |
|---|---|
| Strings in strings report (`strings.json`/`strings.md`) | **1980/1980 (100%)** — Arabic 576/576, Latin 1224/1224 |
| Strings in recovered source | **1977/1980 (99.85%)** — only empty `b''` is report-only, named |
| Constants by script | Arabic 603/603, English 1200/1200, other 270/270 |
| Structure (`structure_detail` metric) | **3401/3408 = 99.79%** |
| Structure (strict every-literal-occurrence metric) | **3319/4536 = 73.2%** |
| Function bodies | 256 complete, 137 partial, 3 not-implemented of 396 |
| Behavioural equivalence | **3/18 binaries** (3/24 scenarios) |

Both structure denominators are documented and neither is narrowed to
raise the ratio: `structure_detail` counts unique modules/classes/
functions/methods/signatures/imports/assignments/constants, while the
stricter metric in `structure.py` counts every literal occurrence in
the source, including inside partial bodies — by that definition the
98% structure target is not met, and the gap is mainly constant
positions inside partial bodies.

Behavioural equivalence holds on `sample_app` in module, standalone
and onefile modes (exact stdout/stderr/exit match); every other first difference is
named in the JSON report. `requests_cases` is a full realistic
`requests` API client (11 classes, 56 functions, 77 unique Arabic and
233 unique English strings) against a deterministic local HTTP server;
its constants measure 343/343 in every mode. Embedded `.bytecode`
(standalone/onefile): py-cdec converts every extracted `.pyc` to
`.py` with per-file compile outcomes named.

**Architectures, with proof limits per architecture** (they differ):

| Target | Analysis / decompile | Executed |
|---|---|---|
| ELF x86_64 | full pipeline, complete bodies | natively and via `qemu-x86_64` probe |
| ELF x86 (i386) | real Nuitka-generated C cross-compiled, constants 188/188 | runnable probe via `qemu-i386`: Arabic+English output, exit 42 |
| ELF aarch64 | real Nuitka-generated C cross-compiled, constants 188/188 | runnable probe via `qemu-aarch64`: Arabic+English output, exit 42 |
| ELF arm32 | real Nuitka-generated C cross-compiled, constants 188/188 | runnable probe via `qemu-arm`: Arabic+English output, exit 42 |
| PE32/PE32+ `.exe`/`.pyd` | real containers carrying a real constants blob, IAT/relocations | a real PE32+ console `.exe` probe ran under wine 9.0: Arabic+English output, exit 42; the `.pyd` modules did not load under wine because `python312.dll` is absent (named) |
| Mach-O arm64/x86_64/fat | real containers carrying a real constants blob | not executed (no macOS) |

The cross-compiled Nuitka ELF modules themselves were not executed
(no target Python/libpython for those architectures); the qemu runs
above are statically linked runnable probes, and the PE surrounding
code is a probe carrying a real blob, not Nuitka-generated code.
Function-body recovery now runs on x86-64, aarch64, arm32 and
x86-32 through a shared body IR with one backend per architecture.
Measured with `tools/measure_arch_bodies.py` on `sample_app` +
`bodies_cases` cross-compiled from the same Nuitka-generated C
(`-O2 -fvisibility=hidden`, release shape), 31 attributed bodies and
57 deterministic behavioural scenarios per architecture
(converted = bodies with lines, recovered = complete bodies,
compiles = bodies that compile, behavioural = recovered Python run
against the fixture source; target binaries themselves are not
executed, no target Python exists here):

| Architecture | converted | recovered | compiles | behavioural |
|---|---|---|---|---|
| x86_64 | 31/31 | 8/31 | 27/31 | 12/57 |
| aarch64 | 31/31 | 3/31 | 31/31 | 3/57 |
| arm32 | 29/31 | 0/31 | 29/29 | 4/57 |
| x86-32 | 29/31 | 6/31 | 29/29 | 3/57 |

Strings are complete on every architecture, not only x86_64:
measured on the rich `strings_cases` fixture (170 unique str/bytes
literals: Arabic, English, mixed, long and bytes) cross-compiled for
ELF x86_64/aarch64/arm32/x86-32 and carried as the real constants
blob in PE (x86_64/x86/aarch64/arm32) and Mach-O (arm64/x86_64)
containers, every architecture reports **170/170 in the strings
report and 170/170 in the recovered source**
(`tests/test_arch_strings.py`).  The deduplicated empty `b""`, which
lives only in the shared constants section, is resolved back into
the recovered source from that evidence.

Behavioural recovery on the cross architectures is therefore real
but partial: unmodelled patterns stay named `__nuitka_unknown__`
instead of being guessed, and arm32/x86-32 module-level bodies are
not recovered when attribution points into a data section (named
attribution error). Real Termux is untested (platform simulation
only).

**py_cdec and Python 3.9-3.14:** the vendored `py_cdec` decompiles
`.pyc`/marshal from any CPython 3.9-3.14 (magics 3425/3439/3495/3531/
3571/3627, each verified against a real interpreter) with a
hand-written marshal reader and a cross-version instruction decoder
carrying that version's opcode table, inline-cache layout, jump-argument
form and code-object layout, because host `marshal`/`dis`
corrupt/misread foreign code objects. Every version's blobs decode on
every host, measured as converted/compiles/behaviour out of the 49-case
corpus (3.9 and 3.10 skip the two cases whose *source* needs newer
syntax):

| blobs \ host | 3.9 | 3.10 | 3.11 | 3.12 | 3.13 | 3.14 |
|---|---|---|---|---|---|---|
| 3.9 | 47/47/41 | 47/47/37 | 47/47/37 | 47/47/37 | 47/47/37 | 47/47/37 |
| 3.10 | 48/48/37 | 48/48/41 | 48/48/37 | 48/48/37 | 48/48/37 | 48/48/37 |
| 3.11 | 49/49/39 | 49/49/39 | 49/49/39 | 49/49/39 | 49/49/39 | 49/49/39 |
| 3.12 | 49/49/39 | 49/49/39 | 49/49/39 | 49/49/43 | 49/49/39 | 49/49/39 |
| 3.13 | 49/49/41 | 49/49/41 | 49/49/41 | 49/49/41 | 49/49/41 | 49/49/41 |
| 3.14 | 49/49/42 | 49/49/42 | 49/49/42 | 49/49/42 | 49/49/42 | 49/49/42 |

Conversion and `py_compile` are complete in every cell. The CFG
engine below is now wired into the printer (`structure.py`):
`if`/`elif`/`else`, `for`, `while`, `try`/`except`/`except*`/
`else`/`finally`, `with` (single manager), `match` (literal, value,
singleton, sequence, mapping, class, capture, wildcard, guard and
or-patterns) and nested combinations are rebuilt as real structure,
with a safe fall-back to the flat emitter for any construct whose
shape is not proven. Measured on the 49-case comprehensive corpus
(98 pyc+marshal blobs generated by CPython 3.14.10, isolated
processes with timeout and memory limit, hosts 3.14 and 3.12):
conversion 196/196, `py_compile` 196/196, behavioural equivalence
**196/196**, zero segfault/hang/OOM; 13 malformed inputs fail with
named errors, also without crashing. Across versions (.pyc generated
by each interpreter, decompiled on a 3.12 host, 49-case corpus plus
feature cases): behavioural 65/76 (3.9), 71/80 (3.10), 75/82
(3.11), 82/82 (3.12), 82/82 (3.13), 82/82 (3.14), with conversion
and compilation complete everywhere and every remaining miss named
(legacy chained-comparison and setup shapes on 3.9/3.10, `match`
class shape on 3.10, kwonly/dataclass/lambda shapes on 3.11).
Declared limits: multi-manager `with`, `try` inside a loop on
3.11+ and some nested/mixed `match` shapes stay flat but
behaviourally correct where measured.

## CFG engine (standalone)

`src/nuitka_decompiler/vendor/py_cdec/cfg.py` is a dependency-free
control-flow graph over the same instruction stream the decompiler uses,
so it works on a real code object and on a `CodeLike` decoded from
another version's `.pyc` (3.9-3.14).  It provides basic blocks (leaders
at entry, jump targets, the instruction after a jump/return, exception
region bounds and handler targets), typed edges (`fallthrough`, `jump`,
`true`, `false`, `exhausted`, `exception`), successors and predecessors,
dominator and post-dominator trees with immediate dominators, natural
loops with nesting, irreducible-region detection, unreachable blocks,
merge points and per-block stack-depth propagation that answers `None`
instead of guessing when an opcode is not in the table.

Exception edges come from `co_exceptiontable` (3.11+) and from the
`SETUP_*` instructions on 3.9/3.10, and a test asserts the decoded
regions equal `dis.Bytecode(...).exception_entries` exactly.

The engine was proven standalone first, then wired into the source
printer through `structure.py` with a safe flat fall-back.
`tests/test_cfg.py` (33 tests) proves blocks, typed edges,
dominators/post-dominators, natural and nested loops, irreducible
regions, exception edges, stack state, merge points and unreachable
blocks on real bytecode generated by each interpreter 3.9-3.14
(3.9.25, 3.10.22, 3.11.18, 3.12.16, 3.13.18, 3.14.10): every
reachable block's stack depth is known and the structured partition
covers each function exactly once, except `except*` shared handler
tails, which are declared `goto` instead of being forced.

## Feature acceptance suite

`tests/test_features.py` runs one case list per language feature
(and/or, ternary, comprehensions, chained comparisons, walrus,
try/except/else/finally, `except*`, match, nested control flow), each in
its own subprocess with a timeout and an address-space limit.  Per case
it records conversion, `compile()`, behavioural equality (stdout, stderr,
exception type and message), an AST comparison after normalisation and
the number of observable side effects.

Cases that are not reconstructed yet are declared in `KNOWN_GAPS` with
their reason and are reported by name: the suite fails if a declared gap
starts passing silently, and fails if any undeclared case changes
behaviour.  The exception-table decoder is checked against CPython's own
`dis.Bytecode(...).exception_entries` on 3.11-3.14.

## Limitations

- **No 100% literal recovery.** Nuitka compiles Python to C to native
  code; the original source text no longer exists in the binary.
  Reconstructed code aims to be readable and behaviourally faithful,
  not identical to the original.
- **Comments and formatting are unrecoverable.** Argument and local
  variable names usually survive in code records and are recovered;
  constant variable names are paired by module-body constant order and
  labelled as heuristic candidates.
- **Function bodies are partial.** Attribution is strong (see measured
  results), but only some bodies are recovered completely; the rest are
  partial with named unknowns (unrecognised conditions, unknown helpers,
  exception paths, loop dispatch). Behavioural equivalence is measured,
  not claimed generally: in 1.0.0 it holds on 3 of 18 measured binaries
  and fails on the rest for named reasons. Body recovery on
  aarch64/arm32/x86-32 is measured separately and remains partial
  (see the architecture table).
- **Optimisation and stripping reduce recovery.** Inlined, specialised
  or dead code may be merged, reordered or missing; stripped binaries
  carry fewer names to anchor reconstruction on.
- **Dynamic behaviour is hard to pin down.** `eval`/`exec`, dynamic
  imports, metaclass-heavy code and C-extension internals can only be
  approximated.
- Results vary by Nuitka version, Python version, platform and build
  mode (standalone/onefile/module). Anything the tool could not recover
  is named in the report rather than silently invented.

## Development

```bash
pip install .
python -m unittest discover -s tests -v
```

Release history is in [CHANGELOG.md](CHANGELOG.md). Project:
[https://github.com/Gisnsl/nuitka-decompiler](https://github.com/Gisnsl/nuitka-decompiler)

## Developer

المطور: أحمد الحراني

تيليجرام: [t.me/maho_s9](https://t.me/maho_s9)

## License

MIT © 2026 أحمد الحراني. See [LICENSE](LICENSE).

The vendored `py_cdec` package under
`src/nuitka_decompiler/vendor/py_cdec/` is
[py-cdec](https://github.com/Gisnsl/py-cdec) 0.1.0 by Ahmed Al-Hrani,
MIT licensed, included with documented 3.13/3.14 integration
touches and its own `LICENSE` and
`NOTICE.md`; it is vendored so `pip install .` works offline and in
Termux without extra downloads.
