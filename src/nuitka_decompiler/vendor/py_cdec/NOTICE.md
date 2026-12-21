# Vendored: py-cdec

This directory contains a copy of **py-cdec 0.1.0**, a
best-effort Python `.pyc` / marshal decompiler, vendored into
nuitka-decompiler so that `.bytecode`-section modules can be recovered
to readable Python source without a network install.  The vendored
copy carries local modifications for Python 3.13/3.14 support,
described under "Modifications" below; authorship and license are
unchanged.

- Upstream: https://github.com/Gisnsl/py-cdec
- Author: Ahmed Al-Hrani (أحمد الحراني), t.me/maho_s9
- License: MIT, Copyright (c) 2026 Ahmed Al-Hrani — full text in
  `LICENSE` next to this file, copied verbatim from upstream.
- Vendored files: `main.py`, `__init__.py`, `LICENSE`.

## Why vendored instead of a package dependency

`pip install .` for nuitka-decompiler must work offline and in Termux.
py-cdec's availability on PyPI was not verified, the code is a single
module, and its only declared dependency (`autopep8>=2.3.2` in the
upstream `pyproject.toml`) is optional in the code itself
(`try: import autopep8 / except: autopep8 = None`, and
`format_with_autopep8` returns the source unchanged when it is
absent).  Vendoring therefore adds no install-time dependency; if
autopep8 happens to be installed it is used for formatting, otherwise
recovery proceeds without it.  Measured 2026-12-20 with autopep8
absent: see `docs/reports/artifacts/0.2.0-py-cdec-upstream-measure.txt`.

## Modifications

Originally vendored byte-identical to upstream 0.1.0 (SHA-256 recorded
in `docs/reports/artifacts/0.2.0-py-cdec-vendored-measure.txt`).
Modified locally on 2026-12-21 for Python 3.14 support, measured
against real uv-installed CPython 3.14.10 / 3.13.18 interpreters:

- Correct pyc magics: 3.14 = `2b 0e 0d 0a` (3627), and 3.13 fixed to
  the released `f3 0d 0d 0a` (3571; the table previously held a
  pre-release value).
- Cross-version instruction decoder for 3.13/3.14 bytecode (opcode
  and inline-cache tables extracted from those interpreters) plus a
  manual marshal reader, so `.pyc`/marshal produced by CPython 3.14
  decompile on older hosts whose `marshal`/`dis` would garble them.
- Expression-builder coverage for 3.12–3.14 opcodes measured as
  missing: `LOAD_SMALL_INT`, `LOAD_FAST_BORROW(_LOAD_FAST_BORROW)`,
  `LOAD_COMMON_CONSTANT`, `LOAD_SPECIAL`, `CALL_KW`, `COPY`/`SWAP`,
  `MAKE_FUNCTION`/`SET_FUNCTION_ATTRIBUTE` (defaults in headers),
  f-string `FORMAT_SIMPLE`/`FORMAT_WITH_SPEC`/`CONVERT_VALUE`,
  `LIST_EXTEND`/`SET_UPDATE`/`DICT_UPDATE`, `BINARY_OP` subscript,
  `BINARY_SLICE`/`STORE_SLICE`, `LOAD_SUPER_ATTR`, `BEFORE_WITH`,
  `CALL_INTRINSIC_1/2`, decorator `CALL 0` self-slot form, and
  3.14 `CALL_FUNCTION_EX` kwargs-dict form; plus class bases,
  `global`/`nonlocal` declarations, PEP 649 `__annotations__`
  synthesis, and import hoisting.
- `LICENSE` is unchanged and copied verbatim from upstream; the
  author credit (Ahmed Al-Hrani, أحمد الحراني, t.me/maho_s9) in the
  output header is preserved.

Integration concerns — per-file timeout and size limits, compile
verification of the recovered source, named fallbacks — still live in
the wrapper `nuitka_decompiler/pyc_source.py`.  Control flow remains
flattened (no CFG reconstruction); that limitation is measured in
`tests/test_py_cdec_314.py`, not hidden.
