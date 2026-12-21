## [1.0.1] - 2026-12-21

### Fixed
- One duplicate bytecode module name in a onefile payload no longer
  disables .pyc decompilation sharding: output stems are preassigned
  in original order, so hundreds of stdlib .pyc files spread across
  cores instead of running on one (measured on a real Termux arm64
  onefile, 318 bytecode entries: the stage sat at 64% with no visible
  progress; it now completes with shard sub-progress).
- Long stages show shard sub-progress and elapsed time; the progress
  bar redraws on a heartbeat so it never looks frozen.
- py-cdec caches instruction lists per code object (re-running `dis`
  was the largest single cost on stdlib modules).
- Bytecode-source batch has a 300s work budget with named
  `decompile_budget_exceeded` skips (original .pyc kept) and
  size-scaled per-file timeouts, instead of losing the whole stage
  to the pipeline deadline.

## Unreleased (cross-architecture strings completeness)

### Fixed
- Deduplicated empty literals (`b""` / `""`) that live only in the
  shared constants section are resolved back into recovered module
  assignments when the store name declares the kind (`BYTES_*` ->
  `b""`); anything without that evidence stays a named missing
  value.  Measured on `strings_cases` (170 unique str/bytes
  literals) for ELF x86_64/aarch64/arm32/x86-32 and PE/Mach-O
  containers: 170/170 in the strings report and 170/170 in the
  recovered source on every architecture
  (`tests/test_arch_strings.py`).
- `tools/build_cross_fixtures.py` now builds the `strings_cases`
  fixture for all cross targets, including PE/Mach-O containers
  carrying its real constants blob.

## Unreleased (multi-arch body recovery)

### Added
- Function-body recovery now supports aarch64, arm32 (ARM + Thumb)
  and x86-32 in addition to x86-64, through a shared body IR
  (`body_ir.py`) with one backend per architecture
  (`body_aarch64.py`, `body_arm32.py`, `body_x86_32.py`) feeding the
  existing symbolic executor and printer in `bodies.py`.  Pure
  stdlib; unmodelled instructions stay named unknowns.
- Cross fixtures for `bodies_cases` on all four architectures and a
  per-architecture measurement tool (`tools/measure_arch_bodies.py`)
  reporting converted/recovered/compiles/behavioural counts.

### Still declared
- arm32/x86-32 module-level bodies are not recovered when
  attribution points the module impl into a data section; this is
  reported as a named attribution error, not decoded as code.
- Behavioural equivalence on the cross fixtures remains partial
  (see the measurement tool output); no target Python exists in the
  build environment, so target binaries themselves are not executed.

## Unreleased (named expressions)

### Fixed
- `COPY 1; STORE_*` is folded into a named expression `(name := value)`
  instead of a statement plus a duplicated value, so a side-effecting
  right-hand side is not evaluated twice (`if (n := len(values)) > 3:`
  now keeps its shape and its single evaluation).
- Chained-comparison folding added for a simple middle operand
  (a name or literal); a call in the middle stays declared as a gap so
  it cannot be evaluated twice.

### Still declared
- Comprehension whose filter contains a walrus still loses the
  surrounding call; `chain_side_effect` and nested comprehension shapes
  stay in `KNOWN_GAPS`.
- `try`/`except`/`finally`, `except*` and `match` reconstruction remain
  unimplemented (regions decode exactly, handlers are not rebuilt).

## Unreleased (CFG engine)

### Added
- `vendor/py_cdec/cfg.py`: standalone, dependency-free control-flow graph
  for CPython 3.9-3.14 bytecode - basic blocks, typed edges (including
  `exception` edges from `co_exceptiontable` and, on 3.9/3.10, from
  `SETUP_*`), dominator and post-dominator trees with immediate
  dominators, natural loops with nesting, irreducible-region detection
  (SCCs with more than one entry), unreachable blocks, merge points and
  per-block stack-depth propagation that reports `None` rather than
  guessing.
- `tests/test_cfg.py`: 25 tests on real bytecode of the running
  interpreter plus hand-built graphs for shapes Python source cannot
  express (irreducible regions, unreachable blocks).  Green on
  3.9-3.14.

### Fixed
- `get_instructions_for` now decodes a `CodeLike` with the embedded
  decoder even when its version equals the host's: such an object has no
  `co_lines`, so host `dis` raised `AttributeError`.
- Post-dominators fill an empty set for blocks that cannot reach a
  terminator instead of omitting the key.

### Declared gaps (CFG engine)
- On 3.9/3.10 the block-for-block parity of a marshal round-trip
  (`CodeLike` vs the host code object) is not proven; the invariants
  (entry block, edges landing on block starts, unreachable detection)
  are.
- 3.9/3.10 compile the loop test as a backward conditional jump, so the
  SCC-based irreducibility detector can report a second entry for a
  `while` nested in `for`; that shape is declared, not asserted.
- The engine is not yet wired into the source printer: structuring
  (if/loop/try reconstruction from the graph) is the next step.

## Unreleased

### Added
- Exception-region support in the vendored decompiler: `CodeLike` keeps
  `co_exceptiontable`, `decode_exception_table()` / `exception_regions()`
  decode protected ranges, handler targets, stack depth and `lasti`, and
  a test compares them against CPython's `dis.Bytecode(...).exception_entries`
  on 3.11-3.14 (exact match).
- `tests/test_features.py`: per-feature acceptance suite with isolated
  subprocesses (timeout + memory limit), behavioural equality including
  stderr and exception messages, normalised AST comparison, side-effect
  counts, and a declared-gap list that fails when a gap silently passes.
- Tuple unpacking now keeps the original target names (`a, b, c = value`)
  instead of emitting `_u1_0` style temporaries.

### Fixed
- `and`/`or` folding no longer requires `COPY 1` to be adjacent to the
  jump: `TO_BOOL`, `NOT_TAKEN`, `NOP` and other stack-neutral
  instructions are skipped on both sides, and nested folds (chains like
  `a and b and c`) fold inside the operand slice.
- Comprehension folding parses the prologue sequentially instead of by
  fixed offsets, so the 3.12-3.14 layouts (extra `GET_ITER`,
  `LOAD_FAST_AND_CLEAR`, `STORE_FAST_LOAD_FAST`, `TO_BOOL`, `POP_ITER`)
  all work, and the loop-variable restore is verified before the tail is
  skipped.
- Blocks whose header or iterable would contain an unresolved `<?>`
  operand are left flat instead of emitting invalid source.

### Known gaps (declared, not hidden)
- `try`/`except`/`else`/`finally` and `except*` reconstruction: the
  regions decode exactly, but handlers are not yet rebuilt into source.
- `match`/`case`: patterns have no intermediate representation yet, and
  class patterns can emit source that does not compile (reported with a
  named error, never as success).
- Chained comparisons (`1 < x < 10`): still flattened, so a middle
  operand can be evaluated twice.
- Walrus (`:=`): emitted as a statement plus a duplicated value instead
  of a named expression.
- Nested comprehensions with two iterables or two conditions, and a
  ternary inside a ternary.
- Comprehensions on Python 3.13 are left flat: that prologue shape is
  not covered by the acceptance suite yet, so the engine declines to
  guess rather than emit a possibly wrong expression.

# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-20

### Added

- Complete strings inventory: every constants-blob string (dict
  keys/values at any depth, code-record names) and native strings
  (UTF-8/UTF-16LE/UTF-16BE/ASCII) in `strings.json`/`strings.md`,
  with separate "in recovered source" and "in strings report"
  counts by script and encoding. Measured: strings report
  1980/1980, recovered source 1977/1980 (only empty `b''` missing,
  named), Arabic 576/576 in both.
- Architectures and formats: ELF32/ELF64, PE32/PE32+
  (`.exe`/`.dll`/`.pyd`) and Mach-O/fat across x86_64, x86, aarch64
  and arm32 — detection, sections, symbols, imports/IAT,
  relocations, constants-blob location and call-pattern lifting.
  Proof limits are stated in `docs/reports/REPORT-1.0.0.md`.
- pip-style progress bar on stderr (percent, stage, ETA) with
  `--progress`/`--no-progress`, and real core-count parallelism:
  `-j 4`, `--j 4`, `-jobs 4`, `--jobs 4` (also `-j4`, `--jobs=4`)
  run independent stages in worker processes with byte-identical
  output for any value.
- `--check-libraries` for optional-library availability; zstandard
  stays an optional onefile extra and the core remains
  dependency-free so plain `pip install .` works on Termux/Android.
- New `strings_cases` fixture (Arabic/English/other scripts,
  encodings, escaped/docstring/dict/bytes strings) and expanded
  corpus/robustness/architecture/strings/progress tests.
- Final presentation touches: full README with editable SVG banner
  and icon in `docs/assets/`, `pip install nuitka-decompiler`
  installation instructions, and the measured 1.0.0 results with
  their explicit limits.

### Fixed

- A user dict containing an `"unknown"` key is no longer dropped as
  an unknown constant (requests strings 326/343 → 343/343).
- Closures, kwargs vectorcall shapes, defaults/decorators, async
  `await`, iterator protocol and merge binding in body recovery;
  a loop-carried register temp is now augmented instead of its
  slot's original parameter name (countdown infinite loop).
- Onefile false positive on aarch64 `.so` (coincidental header with
  a control-char file name and zero body) and a constants-blob
  decode crash on false candidates.

## [0.3.0] - 2026-12-20

### Added

- Behavioural-equivalence round: global-accessor identity, kwargs
  vectorcall recovery, iterator protocol and loop structuring, and
  module-body reconstruction from the constant sequence (imports with
  confidence, ordered assignments, defaults, class bases, entry
  guard). `sample_app` standalone and onefile now match the original
  exactly (stdout/stderr/exit); equivalence holds on 2/15 measured
  binaries and fails elsewhere for named reasons.
- New fixtures `behavior_cases` (argv/env/files/exit code) and
  `requests_cases` (full `requests` API client, 11 classes, 56
  functions, Arabic/English strings, local HTTP server), each built
  in module/standalone/onefile mode and measured layer by layer.
- Scenario-based behaviour measurement (identical argv/env, separate
  working directories, side-effect file comparison, determinism
  double-run) and per-script constant counts (Arabic/English/other).
- Reconstruction safety net repairs empty blocks and single
  uncompilable lines with named placeholders instead of discarding
  the whole module.

## [0.2.0] - 2026-12-20

### Added

- Native-to-Python function attribution with named evidence and
  confidence (creation-site patterns, constants-slot references,
  module-body attribution), measured 9/9, 24/26 and 22/23 code records
  on the three fixtures.
- Function-body recovery: built-in x86-64 decoder (standard library
  only, 100% instruction-boundary agreement with an external disassembler on the
  attributed fixture functions), symbolic lifting of Nuitka helper /
  CPython API patterns, and control-flow structuring
  (if/elif/else, while, break/continue, proven try/except). Complete
  bodies rose from 0 (0.1.0) to 5/9, 5-6/24 and 5-6/22 per fixture;
  the rest are partial with named unknowns. Behavioural equivalence
  still fails on all nine measured binaries (main/module-level logic
  partial) and is not claimed.
- Vendored [py-cdec](https://github.com/Gisnsl/py-cdec) 0.1.0
  (MIT, © Ahmed Al-Hrani, unmodified, with LICENSE/NOTICE) decompiles
  extracted embedded `.bytecode` `.pyc` files to `.py` under
  `bytecode_source/`; measured compile rates 131/290 (45%) and
  140/389 (36%), every failure named.
- New `bodies_cases` fixture; measurement gained attribution and
  bodies layers; pipeline is now eleven stages.

## [0.1.0] - 2026-12-20

### Added

- Initial release.
- Command-line interface: `nuitka-decompiler -i <input> -o <output_dir>`
  with `--help`, `--version`, `--quiet` and visible per-stage progress on stderr.
- Analysis pipeline: format/Nuitka detection, onefile unpacking, constants
  location and parsing, embedded-bytecode extraction, native-code analysis,
  function lifting, Python module reconstruction and JSON/Markdown reports.
- Per-stage deadlines and fault isolation: a failing stage is recorded by name
  in the report instead of aborting the whole run.
- Honest input validation: Python source files (`.py`), missing files and
  empty files are rejected with a clear message and a non-zero exit code;
  non-Nuitka binaries are analysed as far as possible with a warning.
- `pip install .` packaging (setuptools, src layout, Python 3.9+,
  standard library only; `zstandard` is the only optional extra).

## Unreleased (CFG engine + structuring)
- py_cdec gained a standalone, dependency-free CFG core
  (`vendor/py_cdec/cfg.py`): basic blocks, typed edges,
  dominator/post-dominator trees, natural/nested loops, irreducible
  detection, exception edges from `co_exceptiontable` (3.11+) and
  `SETUP_*` (3.9/3.10), stack-state propagation, merge points and
  unreachable blocks, version-aware for CPython 3.9-3.14 and proven
  on real bytecode from each interpreter (33 tests).
- The CFG is wired into the printer (`structure.py`): try/except/
  except*/else/finally, with, match and while shapes are rebuilt as
  real structure with a safe flat fall-back. Measured on the
  49-case 3.14 corpus: conversion/compilation/behavioural
  196/196/196, zero segfault/hang/OOM.
