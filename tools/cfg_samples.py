#!/usr/bin/env python3
"""Generate real ``.pyc`` CFG samples with every CPython 3.9-3.14.

Each sample module is compiled by the *target* interpreter itself (found
through ``uv python find``, the ``CFG_PYTHON_<major>_<minor>`` environment
variables, or ``python3.<minor>`` on ``PATH``), never by the host, so the
bytecode, jump encoding and exception table are exactly what that version
emits.  A ``manifest.json`` records the interpreter version string, the
``.pyc`` magic, size and SHA-256 for every generated file, plus a named
reason for every version that could not be generated.

Usage::

    python3 tools/cfg_samples.py [output-dir]

The default output directory is ``/tmp/cfg-samples``.  Nothing is written
into the package tree.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

VERSIONS: Tuple[Tuple[int, int], ...] = (
    (3, 9), (3, 10), (3, 11), (3, 12), (3, 13), (3, 14),
)

#: Sample sources.  ``min_version`` gates syntax a version cannot parse
#: (``match`` needs 3.10, ``except*`` needs 3.11); everything else is
#: written in the common 3.9 subset so the same function can be compared
#: across all six versions.
SAMPLES: Dict[str, Tuple[Tuple[int, int], str]] = {
    "common": ((3, 9), '''
def f_if(x):
    if x > 0:
        return 1
    elif x == 0:
        return 0
    return -1


def f_for(xs):
    total = 0
    for x in xs:
        if x < 0:
            continue
        if x > 100:
            break
        total += x
    else:
        total += 1000
    return total


def f_while(x):
    while x > 1:
        x //= 2
    else:
        x += 1
    return x


def f_try(text):
    try:
        return int(text)
    except ValueError:
        return -1
    except (TypeError, OverflowError):
        return -2
    finally:
        pass


def f_try_else(text):
    try:
        value = int(text)
    except ValueError:
        return -1
    else:
        return value * 2


def f_with(path):
    with open(path) as handle:
        return handle.read()


def f_nested(rows):
    count = 0
    for row in rows:
        for cell in row:
            while cell > 0:
                cell -= 1
                count += 1
    return count


def f_bool(a, b, c):
    if a and b or c:
        return 1
    return 0


def f_ternary(a, b):
    return a if a > b else b


def f_comp(xs):
    return [x * 2 for x in xs if x > 0]


def f_gen(xs):
    for x in xs:
        yield x + 1


def f_call(a, b):
    return len([a, b]) + max(a, b)


def f_unreachable(x):
    return x
    y = x + 1
    return y
'''),
    "match": ((3, 10), '''
def f_match(x):
    match x:
        case 1:
            return "one"
        case [first, *rest]:
            return first
        case {"key": value}:
            return value
        case _:
            return "other"
'''),
    "except_star": ((3, 11), '''
def f_except_star(fn):
    result = 0
    try:
        result = fn()
    except* ValueError:
        result = -1
    except* TypeError:
        result = -2
    return result
'''),
}

_COMPILE_SNIPPET = (
    "import py_compile, sys\n"
    "py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)\n"
    "print(sys.version.split()[0])\n"
)


def find_interpreter(version: Tuple[int, int]) -> Optional[str]:
    """Locate a CPython ``version`` interpreter, or None (named skip)."""
    env = os.environ.get("CFG_PYTHON_%d_%d" % version)
    if env and Path(env).exists():
        return env
    uv = shutil.which("uv") or str(
        Path.home() / "workspace" / "tools" / "bin" / "uv")
    if Path(uv).exists():
        try:
            out = subprocess.run(
                [uv, "python", "find", "%d.%d" % version],
                capture_output=True, text=True, timeout=30)
            candidate = out.stdout.strip()
            if out.returncode == 0 and candidate and Path(candidate).exists():
                return candidate
        except (OSError, subprocess.TimeoutExpired):
            pass
    return shutil.which("python%d.%d" % version)


def generate(outdir: Path, timeout: float = 30.0) -> Dict[str, object]:
    """Compile every sample with every available interpreter.

    Returns the manifest dict; also writes ``manifest.json`` in
    ``outdir``.  A version whose interpreter is missing or fails is
    recorded under ``skipped`` with the reason, never silently dropped.
    """
    outdir.mkdir(parents=True, exist_ok=True)
    manifest: Dict[str, object] = {"samples": [], "skipped": []}
    samples: List[Dict[str, object]] = manifest["samples"]  # type: ignore[assignment]
    skipped: List[Dict[str, object]] = manifest["skipped"]  # type: ignore[assignment]
    for version in VERSIONS:
        label = "%d.%d" % version
        interpreter = find_interpreter(version)
        if interpreter is None:
            skipped.append({
                "version": label,
                "reason": "interpreter_not_found: no uv python, "
                          "CFG_PYTHON_%d_%d, or python%s on PATH"
                          % (version[0], version[1], label),
            })
            continue
        for name, (min_version, source) in sorted(SAMPLES.items()):
            if version < min_version:
                skipped.append({
                    "version": label,
                    "sample": name,
                    "reason": "syntax_requires_python_%d.%d" % min_version,
                })
                continue
            src_path = outdir / ("sample-%s-%s.py" % (name, label))
            pyc_path = outdir / ("sample-%s-%s.pyc" % (name, label))
            src_path.write_text(source, encoding="utf-8")
            try:
                proc = subprocess.run(
                    [interpreter, "-c", _COMPILE_SNIPPET,
                     str(src_path), str(pyc_path)],
                    capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                skipped.append({
                    "version": label, "sample": name,
                    "reason": "compile_timeout_after_%ss" % timeout,
                })
                continue
            if proc.returncode != 0 or not pyc_path.exists():
                skipped.append({
                    "version": label, "sample": name,
                    "reason": "compile_failed: %s"
                              % (proc.stderr.strip().splitlines() or ["?"])[-1],
                })
                continue
            raw = pyc_path.read_bytes()
            samples.append({
                "version": label,
                "interpreter": interpreter,
                "interpreter_version": proc.stdout.strip(),
                "sample": name,
                "pyc": str(pyc_path),
                "magic": raw[:4].hex(),
                "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
            })
    (outdir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    return manifest


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    outdir = Path(argv[0]) if argv else Path("/tmp/cfg-samples")
    manifest = generate(outdir)
    for entry in manifest["samples"]:  # type: ignore[union-attr]
        print("%s %-12s %s (%s bytes, magic %s)" % (
            entry["version"], entry["sample"], entry["pyc"],
            entry["size"], entry["magic"]))
    for entry in manifest["skipped"]:  # type: ignore[union-attr]
        print("SKIP %s %s: %s" % (
            entry["version"], entry.get("sample", ""), entry["reason"]))
    print("manifest: %s" % (outdir / "manifest.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
