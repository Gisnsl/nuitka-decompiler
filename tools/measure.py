#!/usr/bin/env python3
"""Layered measurement of nuitka-decompiler against the built fixtures.

Layers (each reported separately; a layer that cannot run says why instead
of counting as 0 or as a pass):

  1. detection     -- the tool runs on the sample and exits 0, producing
                      an output directory (and a JSON report if it emits one)
  2. onefile       -- for onefile samples: payload unpacking is evidenced by
                      recovered files beyond a bare stub report
  3. constants     -- literal constants from fixtures/src/<name>.py (strings
                      and numbers, via ast) found verbatim in recovered text
  4. structure     -- modules / classes / functions named in the source that
                      appear as def/class in recovered .py files
  5. attribution   -- native->Python function attribution as declared in the
                      tool's report.json (explicit counts, a ratio, or
                      per-function records carrying a Python name/qualname).
                      If report.json carries no attribution fields yet, the
                      layer reports "unavailable" with the reason -- never 0.
  6. bodies        -- per expected function (qualname-aware, from the source
                      via ast): recovered / partial / not_implemented /
                      missing, judged from the recovered .py AST.  A body
                      that is only a docstring, pass, ..., return None or
                      raise NotImplementedError is a stub, unless the source
                      body itself is exactly that.  "partial" = substantive
                      statements plus a NotImplementedError raise or a
                      placeholder marker.  This layer judges presence of a
                      body, not its correctness -- behavior judges that.
  7. py_compile    -- every recovered .py compiles with py_compile
  8. behavior      -- original (standalone/onefile binary, or the source for
                      module mode) vs recovered main module, per declared
                      scenario (BEHAVIOR_SCENARIOS: argv + extra env; samples
                      without an entry get one bare scenario).  Both sides
                      receive the same argv and environment and run in
                      separate fresh temporary working directories; stdout,
                      stderr, exit code AND the files left in the working
                      directory (relative names + content hashes) must match
                      exactly, with the first difference and its kind named.
                      The original is run twice per scenario: if its own two
                      runs differ, the sample is flagged nondeterministic
                      instead of blaming the recovery.  Both sides run with
                      a pinned environment (PYTHONHASHSEED=0, TZ=UTC,
                      UTF-8 I/O); hex addresses and the known output/source/
                      working-directory paths are normalised before comparing
                      (declared in the JSON meta), everything else is exact.
  9. strings       -- every unique str/bytes literal in the fixture source
                      (ast Constants, docstrings and f-string fragments
                      included, empty/single-char included), classified by
                      script/language family and by encoding class, checked
                      SEPARATELY in (a) the recovered .py source and
                      (b) the tool's strings report (report.json
                      native.strings plus any *string* output files).
                      Denominators are the unique-literal counts; see
                      DENOMINATORS in the JSON meta for exact definitions.
 10. structure_detail -- modules / classes / functions / methods /
                      signatures (parameter-name sequences) / imports /
                      module-level assignments / constants, each with its
                      own found/expected denominator and missing names,
                      plus a count-weighted overall ratio.

Every sample also carries its artifact architecture (ELF e_machine /
PE machine / Mach-O cputype / module filename tag); summaries roll up
per sample, per mode and per architecture.  A non-host-architecture
binary is measured statically and its behavior layer is skipped with
that reason instead of failing to spawn.

Defensive by design: if the tool (or a parallel feature such as
attribution/bodies) is not merged yet, the run still completes, names the
absence per sample/layer, and the independent layers still run.  Re-run
after each merge for before/after numbers on identical layers.

Usage:
    python3 tools/measure.py [--sample sample_app] [--timeout 600]
                             [--behavior-timeout 60]
                             [--out /tmp/nuitka-measure] [--json PATH]
                             [--skip-behavior]
    Default samples: DEFAULT_SAMPLES below (sample_app, edge_cases,
                     bodies_cases, behavior_cases, requests_cases,
                     strings_cases).
                     Adding a fixture = drop fixtures/src/<name>.py, build
                     it with tools/build_fixtures.py --source <name>, then
                     either pass --sample <name> or append the name to
                     DEFAULT_SAMPLES (and, if it needs argv/env, an entry
                     in BEHAVIOR_SCENARIOS).  A sample that is not built
                     yet is reported skipped per layer, never as a failure,
                     so listing a pending sample is safe.
    Default JSON:    docs/reports/measure.json
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "fixtures" / "src"
BUILD_DIR = ROOT / "fixtures" / "build"
VENV_PYTHON = ROOT / ".venv-fixtures" / "bin" / "python"

LAYERS = ("detection", "onefile", "constants", "strings", "structure",
          "structure_detail", "attribution", "bodies", "py_compile",
          "behavior")

# Fixture stems measured when no --sample is given.  Append a name here to
# add a sample permanently; unbuilt samples report skipped, so a name may
# be listed before its builds exist.
DEFAULT_SAMPLES = ["sample_app", "edge_cases", "bodies_cases",
                   "behavior_cases", "requests_cases", "strings_cases"]

# Behavior scenarios per sample: each entry is one paired run of the
# original and the recovered module with identical argv and extra env, in
# separate temporary working directories.  Samples without an entry run a
# single bare scenario (no argv, no extra env), as before.
BEHAVIOR_SCENARIOS = {
    "behavior_cases": [
        {"id": "normal-argv-env",
         "argv": ["أحمد", "7"],
         "env": {"BEHAVIOR_CASES_TOKEN": "token-030"}},
        {"id": "fail-exit-code",
         "argv": ["--fail"],
         "env": {"BEHAVIOR_CASES_TOKEN": "token-030"}},
        {"id": "defaults-other-token",
         "argv": [],
         "env": {"BEHAVIOR_CASES_TOKEN": "token-defaults"}},
    ],
}
DEFAULT_BEHAVIOR_SCENARIO = {"id": "default", "argv": [], "env": {}}

# Pinned for both original and recovered behavior runs so set/dict hash
# order, timezone and text encoding cannot differ between the two sides.
BEHAVIOR_ENV = {
    "PYTHONHASHSEED": "0",
    "TZ": "UTC",
    "PYTHONIOENCODING": "utf-8",
    "PYTHONUTF8": "1",
    "LC_ALL": "C.UTF-8",
    # Keep __pycache__ out of the side-effect file comparison.
    "PYTHONDONTWRITEBYTECODE": "1",
}

# Source patterns whose output may legitimately differ run to run.  Named
# in the report; the double-run of the original is the empirical check.
NONDETERMINISM_PATTERNS = [
    (r"\brandom\.\w+\(", "random"),
    (r"\btime\.(time|sleep|monotonic)\b", "time"),
    (r"\bdatetime\.(now|today|utcnow)\b", "datetime-now"),
    (r"\bos\.urandom\b", "os.urandom"),
    (r"\buuid\.uuid\w*\(", "uuid"),
    (r"\basyncio\.sleep\b", "asyncio.sleep (timing)"),
    (r"\bid\(", "id() address"),
]


# ---------------------------------------------------------------- discovery

_ELF_MACHINES = {3: "x86", 40: "arm", 62: "x86_64", 183: "aarch64",
                 243: "riscv64"}
_PE_MACHINES = {0x014C: "x86", 0x8664: "x86_64", 0x01C0: "arm",
                0xAA64: "aarch64"}
_MACHO_CPUS = {7: "x86", 0x01000007: "x86_64", 12: "arm",
               0x0100000C: "aarch64"}
_HOST_ARCH = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64",
              "arm64": "aarch64", "i386": "x86", "i686": "x86",
              "armv7l": "arm"}


def detect_arch(path: Path) -> str | None:
    """Architecture from the artifact header (or module filename tag).

    ELF e_machine, PE COFF machine, Mach-O cputype; the filename tag
    (e.g. .cpython-312-aarch64-linux-gnu.so) is only a fallback.
    Returns None when nothing identifies it -- never a guess.
    """
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        head = b""
    arch = None
    if head[:4] == b"\x7fELF" and len(head) >= 20:
        endian = "<" if head[5] == 1 else ">"
        machine = int.from_bytes(head[18:20], "little" if endian == "<"
                                 else "big")
        arch = _ELF_MACHINES.get(machine, f"elf-machine-{machine}")
    elif head[:2] == b"MZ" and len(head) >= 0x40:
        pe_off = int.from_bytes(head[0x3C:0x40], "little")
        if pe_off + 6 <= len(head) and head[pe_off:pe_off + 4] == b"PE\0\0":
            machine = int.from_bytes(head[pe_off + 4:pe_off + 6], "little")
            arch = _PE_MACHINES.get(machine, f"pe-machine-{machine:#x}")
    elif head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                      b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce") \
            and len(head) >= 8:
        endian = "little" if head[:4] in (b"\xcf\xfa\xed\xfe",
                                          b"\xce\xfa\xed\xfe") else "big"
        cpu = int.from_bytes(head[4:8], endian)
        arch = _MACHO_CPUS.get(cpu, f"macho-cpu-{cpu:#x}")
    if arch is None:
        match = re.search(r"(x86_64|amd64|aarch64|arm64|armv7l|i[36]86)",
                          path.name)
        if match:
            arch = _HOST_ARCH.get(match.group(1), match.group(1))
    return arch


def host_arch() -> str | None:
    import platform
    return _HOST_ARCH.get(platform.machine().lower())


def discover_samples(names: list[str]) -> list[dict]:
    """One entry per (sample, mode, architecture artifact).

    The canonical artifact per mode is always listed (skipped when not
    built); additional architecture variants found next to it (extra
    module .so/.pyd tags, <name>-<arch>.dist dirs, <name>-*.bin
    onefiles) become their own entries so per-arch numbers are real.
    """
    samples = []
    seen: set[tuple[str, str, str]] = set()
    for name in names:
        module = sorted((BUILD_DIR / "module").glob(f"{name}*.so")) + sorted(
            (BUILD_DIR / "module").glob(f"{name}*.pyd")
        )
        standalone = [BUILD_DIR / "standalone" / f"{name}.dist" / f"{name}.bin"]
        standalone += sorted(
            p for dist in (BUILD_DIR / "standalone").glob(f"{name}-*.dist")
            for p in dist.glob("*.bin"))
        onefile = [BUILD_DIR / "onefile" / f"{name}.bin"]
        onefile += sorted((BUILD_DIR / "onefile").glob(f"{name}-*.bin"))
        candidates = [("module", p) for p in
                      (module or [BUILD_DIR / "module" / f"{name}.so"])]
        candidates += [("standalone", p) for p in standalone]
        candidates += [("onefile", p) for p in onefile]
        for mode, path in candidates:
            key = (name, mode, str(path))
            if key in seen:
                continue
            seen.add(key)
            exists = path.is_file()
            samples.append(
                {
                    "name": name,
                    "mode": mode,
                    "path": path,
                    "exists": exists,
                    "bytes": path.stat().st_size if exists else None,
                    "source": SRC_DIR / f"{name}.py",
                    "arch": detect_arch(path) if exists else None,
                }
            )
    return samples


def tool_command() -> tuple[list[str], dict]:
    """Prefer an installed console script; fall back to PYTHONPATH=src."""
    env = dict(os.environ)
    venv_script = ROOT / ".venv-fixtures" / "bin" / "nuitka-decompiler"
    if venv_script.is_file():
        return [str(venv_script)], env
    python = str(VENV_PYTHON) if VENV_PYTHON.is_file() else sys.executable
    src = ROOT / "src"
    if src.is_dir():
        env["PYTHONPATH"] = str(src) + os.pathsep + env.get("PYTHONPATH", "")
    return [python, "-m", "nuitka_decompiler"], env


# ------------------------------------------------------- independent layers

def expected_constants(source: Path) -> list[str]:
    """String/number literals from the fixture source (independent of tool)."""
    if not source.is_file():
        return []
    tree = ast.parse(source.read_text(encoding="utf-8"))
    values: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float)):
            text = str(node.value)
            if len(text) >= 2 and text not in values:  # skip ''/0/1 noise
                values.append(text)
    return values


def expected_structure(source: Path) -> dict:
    if not source.is_file():
        return {"functions": [], "classes": []}
    tree = ast.parse(source.read_text(encoding="utf-8"))
    functions, classes = [], []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append(node.name)
        elif isinstance(node, ast.ClassDef):
            classes.append(node.name)
    return {"functions": sorted(set(functions)), "classes": sorted(set(classes))}


def _is_docstring(stmt: ast.stmt) -> bool:
    return (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str))


def _raises_not_implemented(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Raise) and sub.exc is not None:
            exc = sub.exc
            name = exc.func.id if isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name) \
                else exc.id if isinstance(exc, ast.Name) else None
            if name == "NotImplementedError":
                return True
    return False


def _substantive_statements(func) -> list[ast.stmt]:
    return [s for s in func.body if not _is_docstring(s)]


def _is_stub(func) -> bool:
    """Docstring-only / pass / ... / return None / raise NotImplementedError."""
    stmts = _substantive_statements(func)
    if not stmts:
        return True
    if len(stmts) == 1:
        stmt = stmts[0]
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) \
                and stmt.value.value is Ellipsis:
            return True
        if isinstance(stmt, ast.Return) and (
                stmt.value is None
                or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None)):
            return True
        if isinstance(stmt, ast.Raise) and _raises_not_implemented(stmt):
            return True
    return False


def expected_functions(source: Path) -> list[dict]:
    """Every def in the source with its qualname (class/nesting aware)."""
    if not source.is_file():
        return []
    tree = ast.parse(source.read_text(encoding="utf-8"))
    found: list[dict] = []

    def visit(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = prefix + child.name
                found.append({
                    "qualname": qualname,
                    "name": child.name,
                    "async": isinstance(child, ast.AsyncFunctionDef),
                    "source_statements": len(_substantive_statements(child)),
                    "source_is_stub": _is_stub(child),
                })
                visit(child, qualname + ".")
            elif isinstance(child, ast.ClassDef):
                visit(child, prefix + child.name + ".")
            else:
                visit(child, prefix)

    visit(tree, "")
    return found


def run_capture(cmd: list[str], timeout: int, env: dict | None = None,
                cwd: Path | None = None) -> dict:
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=env,
            cwd=str(cwd) if cwd else None, check=False,
        )
        return {
            "status": "ok" if proc.returncode == 0 else "exit-nonzero",
            "returncode": proc.returncode,
            "seconds": round(time.monotonic() - started, 1),
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "stderr_tail": proc.stderr[-2000:],
        }
    except subprocess.TimeoutExpired as exc:
        def _text(value) -> str:
            if isinstance(value, bytes):
                return value.decode("utf-8", "replace")
            return value or ""
        return {
            "status": "timeout",
            "returncode": None,
            "seconds": round(time.monotonic() - started, 1),
            "stdout": _text(exc.stdout),
            "stderr": _text(exc.stderr),
            "stderr_tail": f"exceeded {timeout}s timeout",
        }
    except OSError as exc:
        return {
            "status": "spawn-failed",
            "returncode": None,
            "seconds": round(time.monotonic() - started, 1),
            "stdout": "",
            "stderr": "",
            "stderr_tail": f"{type(exc).__name__}: {exc}",
        }


def _behavior_env(extra: dict | None = None) -> dict:
    env = dict(os.environ)
    env.update(BEHAVIOR_ENV)
    if extra:
        env.update(extra)
    return env


# Module-mode behaviour: a compiled extension module does nothing on
# import and its recovered .py carries no __main__ guard, so both the
# original source and the recovered module are run through the same
# wrapper: load as a module, then call main() if defined, exiting
# with its integer return value.  Declared here so the comparison is
# symmetric and auditable.
MODULE_MAIN_WRAPPER = (
    "import importlib.util, sys\n"
    "spec = importlib.util.spec_from_file_location('measured_module', sys.argv[1])\n"
    "mod = importlib.util.module_from_spec(spec)\n"
    "sys.argv = [sys.argv[1]] + sys.argv[2:]\n"
    "spec.loader.exec_module(mod)\n"
    "main = getattr(mod, 'main', None)\n"
    "if callable(main):\n"
    "    result = main()\n"
    "    sys.exit(result if isinstance(result, int) else 0)\n"
)


def original_command(sample: dict) -> tuple[list[str] | None, str]:
    if sample["mode"] in ("standalone", "onefile") and sample["exists"]:
        return [str(sample["path"])], f"{sample['mode']} binary"
    if sample["source"].is_file():
        python = str(VENV_PYTHON) if VENV_PYTHON.is_file() else sys.executable
        return [python, "-c", MODULE_MAIN_WRAPPER, str(sample["source"])], \
            "source via module-main wrapper (module mode has no runnable binary)"
    return None, "no runnable original"


# ------------------------------------------------------------ tool layers

def _load_report(reports: list[Path]) -> tuple[dict | None, str | None]:
    """Prefer report.json; return (payload, filename) or (None, reason)."""
    if not reports:
        return None, "tool emitted no JSON report"
    ordered = sorted(reports, key=lambda p: (p.name != "report.json", p.name))
    for path in ordered:
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError) as exc:
            return None, f"{path.name} unreadable: {type(exc).__name__}: {exc}"
        if isinstance(payload, dict):
            return payload, path.name
    return None, "JSON report is not an object"


_ATTRIBUTED_KEYS = ("attributed", "attributed_functions", "attributed_count",
                    "functions_attributed", "matched", "matched_functions")
_TOTAL_KEYS = ("total", "total_functions", "native_functions", "functions_total",
               "candidates", "considered")
_PYTHON_NAME_KEYS = ("python_name", "qualname", "python_qualname",
                     "attributed_to", "python_function", "recovered_name")


def _walk_dicts(node, path: str = ""):
    if isinstance(node, dict):
        yield path or "<root>", node
        for key, value in node.items():
            yield from _walk_dicts(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for index, value in enumerate(node[:2000]):
            yield from _walk_dicts(value, f"{path}[{index}]")


def attribution_layer(reports: list[Path], expected: list[dict]) -> dict:
    """Native->Python attribution exactly as report.json declares it.

    Recognised shapes (first found wins, field path named in the result):
      a) a dict with attributed*/total* integer counts;
      b) a numeric *attribut* ratio/coverage field;
      c) a list of per-function records carrying a Python name/qualname
         (or an explicit attributed flag) next to a native identity.
    No such field -> status "unavailable" with the reason, never 0.
    """
    payload, info = _load_report(reports)
    if payload is None:
        return {"status": "unavailable",
                "detail": f"غير متاح: {info}"}
    report_name = info
    expected_names = {e["qualname"] for e in expected} | {e["name"] for e in expected}

    def matched_expected(names: list[str]) -> int:
        hits = set()
        for name in names:
            for exp in expected:
                if name == exp["qualname"] or name.endswith("." + exp["qualname"]) \
                        or name == exp["name"]:
                    hits.add(exp["qualname"])
        return len(hits)

    # (a) explicit counts anywhere in the report
    for path, node in _walk_dicts(payload):
        attributed = next((node[k] for k in _ATTRIBUTED_KEYS
                           if isinstance(node.get(k), int)), None)
        total = next((node[k] for k in _TOTAL_KEYS
                      if isinstance(node.get(k), int)), None)
        in_attribution_context = "attribut" in path.lower() or any(
            "attribut" in k.lower() for k in node)
        if attributed is not None and total and in_attribution_context:
            names = [str(n) for n in node.get("attributed_names", [])
                     if isinstance(n, str)]
            return {
                "status": "ok" if attributed >= total else
                          ("partial" if attributed else "failed"),
                "attributed": attributed, "total": total,
                "ratio": round(attributed / total, 4),
                "expected_matched": matched_expected(names) if names else None,
                "expected_total": len(expected),
                "source_field": f"{report_name}:{path}",
                "detail": "explicit attributed/total counts in report",
            }

    # (b) a declared ratio
    for path, node in _walk_dicts(payload):
        for key, value in node.items():
            if "attribut" in key.lower() and isinstance(value, (int, float)) \
                    and not isinstance(value, bool) and 0 <= value <= 1:
                return {
                    "status": "ok" if value >= 1 else ("partial" if value else "failed"),
                    "attributed": None, "total": None, "ratio": value,
                    "expected_matched": None, "expected_total": len(expected),
                    "source_field": f"{report_name}:{path}.{key}",
                    "detail": "declared attribution ratio in report (no counts)",
                }

    # (c) per-function records with a Python identity
    best: tuple[str, list[dict]] | None = None

    def scan_lists(node, path: str) -> None:
        nonlocal best
        if isinstance(node, dict):
            for key, value in node.items():
                scan_lists(value, f"{path}.{key}" if path else str(key))
        elif isinstance(node, list) and node and all(isinstance(x, dict) for x in node):
            has_marker = any(
                any(k in entry for k in _PYTHON_NAME_KEYS) or "attributed" in entry
                for entry in node)
            has_native = any(any(k in entry for k in ("address", "native_name", "name"))
                             for entry in node)
            if has_marker and has_native and (best is None or len(node) > len(best[1])):
                best = (path, node)

    scan_lists(payload, "")
    if best is not None:
        path, records = best
        names: list[str] = []
        attributed = 0
        for entry in records:
            name = next((entry[k] for k in _PYTHON_NAME_KEYS
                         if isinstance(entry.get(k), str) and entry[k]), None)
            flag = entry.get("attributed")
            if name or flag is True:
                attributed += 1
                if name:
                    names.append(name)
        matched = matched_expected(names)
        return {
            "status": "ok" if records and attributed >= len(records) else
                      ("partial" if attributed else "failed"),
            "attributed": attributed, "total": len(records),
            "ratio": round(attributed / len(records), 4) if records else None,
            "expected_matched": matched, "expected_total": len(expected),
            "expected_names_found": sorted(
                n for n in names if n in expected_names
                or any(n.endswith("." + q) for q in expected_names))[:50],
            "source_field": f"{report_name}:{path}",
            "detail": "counted from per-function records carrying a Python name",
        }

    return {
        "status": "unavailable",
        "attributed": None, "total": None, "ratio": None,
        "expected_matched": None, "expected_total": len(expected),
        "source_field": report_name,
        "detail": "غير متاح: report.json has no attribution fields yet "
                  "(no attributed/total counts, ratio, or per-function "
                  "Python names) -- attribution not merged or not reported",
    }


_PLACEHOLDER_RE = re.compile(
    r"TODO|FIXME|not recovered|unrecovered|placeholder|body unknown", re.I)


def bodies_layer(recovered_py: list[Path], expected: list[dict],
                 out_dir: Path) -> dict:
    """Classify each expected function's recovered body via AST."""
    if not expected:
        return {"status": "unavailable",
                "detail": "غير متاح: no expected functions in fixture source"}
    if not recovered_py:
        return {"status": "unavailable",
                "detail": "غير متاح: tool produced no recovered .py to inspect",
                "expected_total": len(expected)}

    # Index recovered defs by qualname and by bare name, in file order.
    by_qualname: dict[str, list[tuple[Path, object, str]]] = {}
    by_name: dict[str, list[tuple[Path, object, str]]] = {}
    unparseable: list[str] = []
    for path in recovered_py:
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            unparseable.append(f"{path.name}: {exc.msg} (line {exc.lineno})")
            continue

        def visit(node: ast.AST, prefix: str) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qualname = prefix + child.name
                    segment = ast.get_source_segment(text, child) or ""
                    by_qualname.setdefault(qualname, []).append((path, child, segment))
                    by_name.setdefault(child.name, []).append((path, child, segment))
                    visit(child, qualname + ".")
                elif isinstance(child, ast.ClassDef):
                    visit(child, prefix + child.name + ".")
                else:
                    visit(child, prefix)

        visit(tree, "")

    used: set[int] = set()
    per_function: list[dict] = []
    counts = {"recovered": 0, "partial": 0, "not_implemented": 0, "missing": 0}
    for exp in expected:
        candidates = by_qualname.get(exp["qualname"]) or by_name.get(exp["name"]) or []
        chosen = next((c for c in candidates if id(c[1]) not in used), None)
        if chosen is None:
            category, detail, statements = "missing", "no def with this name recovered", 0
            recovered_file = None
        else:
            used.add(id(chosen[1]))
            path, func, segment = chosen
            recovered_file = str(path.relative_to(out_dir)) \
                if path.is_relative_to(out_dir) else path.name
            statements = len(_substantive_statements(func))
            if _is_stub(func) and not exp["source_is_stub"]:
                category = "not_implemented"
                detail = "stub body (docstring/pass/.../return None/" \
                         "raise NotImplementedError)"
            elif _is_stub(func) and exp["source_is_stub"]:
                category, detail = "recovered", "source body is itself a stub"
            elif _raises_not_implemented(func) or _PLACEHOLDER_RE.search(segment):
                category = "partial"
                detail = "substantive statements plus NotImplementedError/" \
                         "placeholder marker"
            else:
                category, detail = "recovered", "substantive body, no stub marker"
        counts[category] += 1
        per_function.append({
            "qualname": exp["qualname"], "category": category,
            "source_statements": exp["source_statements"],
            "recovered_statements": statements,
            "recovered_file": recovered_file, "detail": detail,
        })

    total = len(expected)
    if counts["recovered"] == total:
        status = "ok"
    elif counts["recovered"] or counts["partial"]:
        status = "partial"
    else:
        status = "failed"
    return {
        "status": status,
        **counts,
        "expected_total": total,
        "unparseable_recovered": unparseable,
        "per_function": per_function,
        "detail": "body presence by AST; correctness is judged by behavior",
    }


def _normalise(text: str, known_paths: list[str]) -> str:
    for path in known_paths:
        if path:
            text = text.replace(path, "<path>")
    return re.sub(r"0x[0-9a-fA-F]+", "0x<addr>", text)


def _first_diff(original: str, recovered: str) -> dict | None:
    orig_lines, rec_lines = original.splitlines(), recovered.splitlines()
    for index in range(max(len(orig_lines), len(rec_lines))):
        orig = orig_lines[index] if index < len(orig_lines) else None
        rec = rec_lines[index] if index < len(rec_lines) else None
        if orig != rec:
            return {"line": index + 1, "original": orig, "recovered": rec}
    return None


def _snapshot_files(cwd: Path) -> dict:
    """Side-effect files left in a run's working directory.

    Keyed by relative POSIX path; content compared by sha256 + size, with
    a short text preview for small UTF-8 files so a diff is readable.
    """
    snapshot = {}
    for path in sorted(p for p in cwd.rglob("*") if p.is_file()):
        data = path.read_bytes()
        entry = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        if len(data) <= 4096:
            try:
                entry["text_preview"] = data.decode("utf-8")[:500]
            except UnicodeDecodeError:
                pass
        snapshot[path.relative_to(cwd).as_posix()] = entry
    return snapshot


def _run_isolated(cmd: list[str], scenario: dict, timeout: int) -> dict:
    """One behavior run in its own fresh temporary working directory."""
    with tempfile.TemporaryDirectory(prefix="nd-behavior-") as tmp:
        cwd = Path(tmp)
        run = run_capture(cmd + list(scenario["argv"]), timeout,
                          env=_behavior_env(scenario["env"]), cwd=cwd)
        run["cwd"] = str(cwd)
        run["files"] = _snapshot_files(cwd)
        return run


def _files_diff(original: dict, recovered: dict) -> dict | None:
    for name in sorted(set(original) | set(recovered)):
        if name not in recovered:
            return {"file": name, "kind": "missing-in-recovered",
                    "original": original[name], "recovered": None,
                    "reason": "original wrote this file, recovered did not"}
        if name not in original:
            return {"file": name, "kind": "extra-in-recovered",
                    "original": None, "recovered": recovered[name],
                    "reason": "recovered wrote a file the original did not"}
        if original[name]["sha256"] != recovered[name]["sha256"]:
            return {"file": name, "kind": "content-differs",
                    "original": original[name], "recovered": recovered[name],
                    "reason": "same file name, different content "
                              f"({original[name]['bytes']} B vs "
                              f"{recovered[name]['bytes']} B)"}
    return None


def _line_diff_reason(stream: str, diff: dict, recovered_stderr: str) -> str:
    if diff["recovered"] is None:
        reason = f"recovered {stream} ends early; missing line {diff['line']}"
    elif diff["original"] is None:
        reason = f"recovered {stream} has an extra line {diff['line']}"
    else:
        reason = f"recovered {stream} line {diff['line']} differs"
    tail = [ln for ln in recovered_stderr.splitlines() if ln.strip()]
    if tail and re.search(r"(Error|Exception|Traceback)", recovered_stderr):
        reason += f"; recovered stderr ends with: {tail[-1][:200]}"
    return reason


def _compare_runs(baseline: dict, run: dict, known_paths: list[str]) -> dict:
    """Compare one recovered (or rerun) run against the original baseline.

    Order of the first difference: spawn/timeout, stdout, stderr, exit
    code, side-effect files -- the order a reader meets them.
    """
    paths = known_paths + [baseline.get("cwd", ""), run.get("cwd", "")]
    stdout_diff = _first_diff(_normalise(baseline["stdout"], paths),
                              _normalise(run["stdout"], paths))
    stderr_diff = _first_diff(_normalise(baseline["stderr"], paths),
                              _normalise(run["stderr"], paths))
    files_diff = _files_diff(baseline["files"], run["files"])
    verdict = {
        "stdout_equal": stdout_diff is None,
        "stderr_equal": stderr_diff is None,
        "exit_equal": run["returncode"] == baseline["returncode"],
        "files_equal": files_diff is None,
        "first_stdout_diff": stdout_diff,
        "first_stderr_diff": stderr_diff,
        "first_files_diff": files_diff,
    }
    verdict["equal"] = all(verdict[k] for k in
                           ("stdout_equal", "stderr_equal",
                            "exit_equal", "files_equal"))
    first = None
    if run["status"] in ("timeout", "spawn-failed") \
            and baseline["status"] not in ("timeout", "spawn-failed"):
        first = {"kind": run["status"],
                 "reason": f"recovered run {run['status']} "
                           f"({run['stderr_tail'][-200:]}) while the "
                           "original completed"}
    elif stdout_diff is not None:
        first = {"kind": "stdout", **stdout_diff,
                 "reason": _line_diff_reason("stdout", stdout_diff,
                                             run["stderr"])}
    elif stderr_diff is not None:
        first = {"kind": "stderr", **stderr_diff,
                 "reason": _line_diff_reason("stderr", stderr_diff,
                                             run["stderr"])}
    elif not verdict["exit_equal"]:
        first = {"kind": "exit_code",
                 "original": baseline["returncode"],
                 "recovered": run["returncode"],
                 "reason": "stdout/stderr match but exit codes differ"}
    elif files_diff is not None:
        first = {"kind": "files", **files_diff}
    verdict["first_difference"] = first
    return verdict


def behavior_layer(sample: dict, recovered_py: list[Path], out_dir: Path,
                   timeout: int) -> dict:
    source_text = sample["source"].read_text(encoding="utf-8", errors="replace") \
        if sample["source"].is_file() else ""
    risks = [label for pattern, label in NONDETERMINISM_PATTERNS
              if re.search(pattern, source_text)]
    cmd, baseline_kind = original_command(sample)
    if cmd is None:
        return {"status": "skipped", "detail": baseline_kind,
                "nondeterminism_risks": risks}
    scenarios = BEHAVIOR_SCENARIOS.get(sample["name"],
                                       [DEFAULT_BEHAVIOR_SCENARIO])

    # Original per scenario, twice, each in its own working directory:
    # the rerun is the empirical determinism check (files included).
    baselines: list[dict] = []
    for scenario in scenarios:
        baseline = _run_isolated(cmd, scenario, timeout)
        if baseline["status"] == "timeout":
            return {"status": "skipped", "baseline": baseline_kind,
                    "detail": f"original timed out after {timeout}s in "
                              f"scenario {scenario['id']}",
                    "nondeterminism_risks": risks}
        if baseline["status"] == "spawn-failed":
            return {"status": "skipped", "baseline": baseline_kind,
                    "detail": f"original did not spawn: {baseline['stderr_tail']}",
                    "nondeterminism_risks": risks}
        rerun = _run_isolated(cmd, scenario, timeout)
        known = [str(out_dir), str(sample["source"]), str(ROOT), cmd[0]]
        check = _compare_runs(baseline, rerun, known)
        baselines.append({"scenario": scenario, "run": baseline,
                          "deterministic": check["equal"],
                          "rerun_first_difference": check["first_difference"]})
    deterministic = all(b["deterministic"] for b in baselines)

    preference = {sample["name"]: 0, "main": 1, "__main__": 2}
    candidates = sorted((p for p in recovered_py if p.stem in preference),
                        key=lambda p: preference[p.stem])
    if not candidates:
        return {"status": "skipped", "baseline": baseline_kind,
                "detail": "no runnable recovered main module found",
                "original_deterministic": deterministic,
                "scenarios": [{"id": b["scenario"]["id"],
                               "argv": b["scenario"]["argv"],
                               "env": b["scenario"]["env"],
                               "original_returncode": b["run"]["returncode"],
                               "original_files": sorted(b["run"]["files"]),
                               "original_deterministic": b["deterministic"]}
                              for b in baselines],
                "nondeterminism_risks": risks}

    python = str(VENV_PYTHON) if VENV_PYTHON.is_file() else sys.executable
    best = None
    for candidate in candidates:
        known_paths = [str(out_dir), str(sample["source"]), str(ROOT),
                       cmd[0], str(candidate)]
        per_scenario = []
        for entry in baselines:
            scenario = entry["scenario"]
            if sample["mode"] == "module":
                recovered_cmd = [python, "-c", MODULE_MAIN_WRAPPER,
                                 str(candidate)]
            else:
                recovered_cmd = [python, str(candidate)]
            run = _run_isolated(recovered_cmd, scenario, timeout)
            verdict = _compare_runs(entry["run"], run, known_paths)
            per_scenario.append({
                "id": scenario["id"],
                "argv": scenario["argv"],
                "env": scenario["env"],
                "status": "ok" if verdict["equal"] else "failed",
                **{k: verdict[k] for k in
                   ("stdout_equal", "stderr_equal", "exit_equal",
                    "files_equal", "equal")},
                "original_status": entry["run"]["status"],
                "recovered_status": run["status"],
                "original_returncode": entry["run"]["returncode"],
                "recovered_returncode": run["returncode"],
                "original_deterministic": entry["deterministic"],
                "original_files": sorted(entry["run"]["files"]),
                "recovered_files": sorted(run["files"]),
                "original_stdout_lines": len(entry["run"]["stdout"].splitlines()),
                "recovered_stdout_lines": len(run["stdout"].splitlines()),
                "first_stdout_diff": verdict["first_stdout_diff"],
                "first_stderr_diff": verdict["first_stderr_diff"],
                "first_files_diff": verdict["first_files_diff"],
                "first_difference": verdict["first_difference"],
                "recovered_stderr_tail": run["stderr_tail"][-500:],
            })
        score = (sum(s["equal"] for s in per_scenario),
                 sum(s["stdout_equal"] for s in per_scenario),
                 sum(s["recovered_stdout_lines"] for s in per_scenario))
        if best is None or score > best[0]:
            best = (score, candidate, per_scenario)
        if all(s["equal"] for s in per_scenario):
            break
    _, chosen, per_scenario = best

    scenarios_equal = sum(s["equal"] for s in per_scenario)
    aggregate = {
        key: all(s[key] for s in per_scenario)
        for key in ("stdout_equal", "stderr_equal", "exit_equal",
                    "files_equal", "equal")
    }
    first_failing = next((s for s in per_scenario if not s["equal"]), None)
    if aggregate["equal"]:
        status = "ok"
    elif not deterministic:
        status = "nondeterministic-original"
    else:
        status = "failed"
    first = per_scenario[0]
    return {
        "status": status,
        "baseline": baseline_kind,
        "recovered_module": str(chosen.relative_to(out_dir)),
        "candidates_tried": [str(c.relative_to(out_dir)) for c in candidates],
        # Aggregate fields kept for compatibility with earlier reports;
        # per-scenario detail is in "scenarios" below.
        "original_status": first["original_status"],
        "recovered_status": first["recovered_status"],
        "original_returncode": first["original_returncode"],
        "recovered_returncode": first["recovered_returncode"],
        **aggregate,
        "scenarios_total": len(per_scenario),
        "scenarios_equal": scenarios_equal,
        "scenarios": per_scenario,
        "first_difference": ({"scenario": first_failing["id"],
                              **first_failing["first_difference"]}
                             if first_failing
                             and first_failing["first_difference"] else None),
        "original_deterministic": deterministic,
        "nondeterminism_risks": risks,
        "original_stdout_lines": first["original_stdout_lines"],
        "recovered_stdout_lines": first["recovered_stdout_lines"],
        "first_stdout_diff": first_failing["first_stdout_diff"]
        if first_failing else None,
        "first_stderr_diff": first_failing["first_stderr_diff"]
        if first_failing else None,
        "first_files_diff": first_failing["first_files_diff"]
        if first_failing else None,
        "recovered_stderr_tail": first_failing["recovered_stderr_tail"]
        if first_failing else "",
        "detail": "per scenario: same argv+env both sides, separate temp "
                  "working directories; stdout, stderr, exit code and "
                  "side-effect files (names+sha256) compared after "
                  "declared normalisation (hex addresses, known "
                  "output/source/root/working-directory paths); "
                  "environment pinned (PYTHONHASHSEED=0, TZ=UTC, UTF-8); "
                  "original run twice per scenario for determinism",
    }

# ------------------------------------------------- strings / structure detail
#
# Denominator definitions (also emitted in the JSON meta):
#   strings: unique str literals and unique bytes literals in the fixture
#     source AST -- docstrings, f-string fragments (JoinedStr constants),
#     empty and single-character literals included; implicit concatenation
#     is one literal (the parser folds it).  Occurrences are counted but
#     the denominator is unique values, so a repeated literal cannot
#     inflate or deflate the ratio.
#   script: dominant writing system of the literal (arabic, latin,
#     cyrillic, cjk, kana, hangul, devanagari, hebrew, greek, other-script,
#     symbol/emoji/digits, empty).  Latin covers English/French/Spanish/
#     German/... -- the source AST does not record which Latin language a
#     literal is, so they are not split by guesswork.
#   encoding class: ascii / bmp-non-ascii (UTF-8 2-3 bytes, one UTF-16
#     unit) / astral (UTF-8 4 bytes, UTF-16 surrogate pair) / control
#     (contains control characters) for str; bytes-utf8 / bytes-utf16 /
#     bytes-binary / bytes-empty for bytes literals.
#   found in recovered source: exact literal in the recovered .py AST, or
#     (length >= 2) the value or its repr verbatim in recovered text.
#     Empty/single-character literals count only as exact AST literals,
#     never as substrings.
#   found in strings report: exact value among report strings (report.json
#     native.strings values, any *string* output file, structured
#     constants sections), or (length >= 4) as a substring of a reported
#     string.  Bytes literals are checked by their decoded UTF-8/UTF-16
#     text when decodable, else by repr.
#   structure_detail categories: modules (the fixture module itself: 1),
#     classes and functions and methods by qualname, signatures by
#     qualname + parameter-name sequence, imports by dotted module name,
#     assignments = module-level target names, constants = the legacy
#     constants denominator.  Overall = sum(found)/sum(expected).

_SCRIPT_RANGES = [
    ("arabic", ((0x0600, 0x06FF), (0x0750, 0x077F), (0x08A0, 0x08FF),
                (0xFB50, 0xFDFF), (0xFE70, 0xFEFF))),
    ("hebrew", ((0x0590, 0x05FF),)),
    ("cyrillic", ((0x0400, 0x04FF),)),
    ("greek", ((0x0370, 0x03FF),)),
    ("devanagari", ((0x0900, 0x097F),)),
    ("cjk", ((0x4E00, 0x9FFF), (0x3400, 0x4DBF))),
    ("kana", ((0x3040, 0x30FF),)),
    ("hangul", ((0xAC00, 0xD7AF),)),
    ("latin", ((0x41, 0x5A), (0x61, 0x7A), (0xC0, 0x24F))),
]


def script_of(value: str) -> str:
    if value == "":
        return "empty"
    counts: dict[str, int] = {}
    for char in value:
        code = ord(char)
        for script, ranges in _SCRIPT_RANGES:
            if any(lo <= code <= hi for lo, hi in ranges):
                counts[script] = counts.get(script, 0) + 1
                break
    if not counts:
        return "symbol"
    # Dominant script; ties broken by _SCRIPT_RANGES order (arabic first,
    # matching the legacy by_script rule for mixed Arabic/Latin).
    best = max(counts.values())
    for script, _ in _SCRIPT_RANGES:
        if counts.get(script) == best:
            return script
    return "symbol"  # pragma: no cover


def encoding_of(value) -> str:
    if isinstance(value, bytes):
        if not value:
            return "bytes-empty"
        for encoding, label in (("utf-8", "bytes-utf8"),
                                ("utf-16-le", "bytes-utf16")):
            try:
                text = value.decode(encoding)
            except UnicodeDecodeError:
                continue
            if text and all(char.isprintable() or char in "\n\t"
                            for char in text):
                # UTF-16LE of ASCII also decodes as UTF-8 with NULs;
                # the NUL pattern is the tell.
                if label == "bytes-utf8" and b"\x00" in value:
                    continue
                return label
        return "bytes-binary"
    if any(ord(char) < 0x20 and char not in "\n\t\r" for char in value):
        return "control"
    if all(ord(char) < 0x80 for char in value):
        return "ascii"
    if any(ord(char) > 0xFFFF for char in value):
        return "astral"
    return "bmp-non-ascii"


def expected_string_literals(source: Path) -> list[dict]:
    """Unique str/bytes literals of the fixture source, classified."""
    if not source.is_file():
        return []
    tree = ast.parse(source.read_text(encoding="utf-8"))
    found: dict[tuple[str, object], dict] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value,
                                                         (str, bytes)):
            kind = "str" if isinstance(node.value, str) else "bytes"
            key = (kind, node.value)
            if key in found:
                found[key]["occurrences"] += 1
            else:
                found[key] = {
                    "value": node.value, "kind": kind, "occurrences": 1,
                    "script": script_of(node.value) if kind == "str"
                              else "bytes",
                    "encoding": encoding_of(node.value),
                    "length": len(node.value),
                }
    return list(found.values())


def _recovered_literals(recovered_py: list[Path]) -> tuple[set, set]:
    strings, blobs = set(), set()
    for path in recovered_py:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8",
                                            errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant):
                if isinstance(node.value, str):
                    strings.add(node.value)
                elif isinstance(node.value, bytes):
                    blobs.add(node.value)
    return strings, blobs


def report_strings(reports: list[Path], out_dir: Path) -> tuple[list[str], list[str]]:
    """Strings the tool itself reports, with their source files named.

    Sources: report.json native.strings[].value, structured constants
    sections when they carry values, and any *string* file in the output
    tree (JSON list/object values or plain text lines).  Absence of all
    of these is reported by the caller, never silently zero.
    """
    values: list[str] = []
    sources: list[str] = []
    payload, _info = _load_report(reports)
    if payload is not None:
        native = payload.get("native") or {}
        entries = native.get("strings") or []
        got = [e["value"] for e in entries
               if isinstance(e, dict) and isinstance(e.get("value"), str)]
        if got:
            values.extend(got)
            sources.append(f"report.json:native.strings ({len(got)})")
        constants = payload.get("constants") or {}
        sections = constants.get("sections")
        if isinstance(sections, list):
            got = []
            for section in sections:
                if isinstance(section, dict):
                    for item in section.get("values") or []:
                        if isinstance(item, str):
                            got.append(item)
            if got:
                values.extend(got)
                sources.append(f"report.json:constants.sections ({len(got)})")
    if out_dir.is_dir():
        for path in sorted(out_dir.rglob("*string*")):
            if not path.is_file() or path.suffix not in (".json", ".txt",
                                                         ".md"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            got: list[str] = []
            if path.suffix == ".json":
                try:
                    data = json.loads(text)
                except ValueError:
                    data = None
                stack = [data]
                while stack:
                    item = stack.pop()
                    if isinstance(item, str):
                        got.append(item)
                    elif isinstance(item, dict):
                        stack.extend(item.values())
                    elif isinstance(item, list):
                        stack.extend(item)
            else:
                got = [line for line in text.splitlines() if line]
            if got:
                values.extend(got)
                sources.append(f"{path.relative_to(out_dir)} ({len(got)})")
    return values, sources


def _ratio(found: int, expected: int) -> float | None:
    return round(found / expected, 4) if expected else None


def strings_layer(source: Path, recovered_py: list[Path],
                  recovered_text: str, reports: list[Path],
                  out_dir: Path) -> dict:
    literals = expected_string_literals(source)
    if not literals:
        return {"status": "unavailable",
                "detail": "غير متاح: no str/bytes literals in fixture source"}
    rec_strings, rec_bytes = _recovered_literals(recovered_py)
    rep_values, rep_sources = report_strings(reports, out_dir)
    rep_set = set(rep_values)
    rep_joined = "\n".join(rep_values)

    def in_source(lit: dict) -> bool:
        value = lit["value"]
        if lit["kind"] == "bytes":
            return value in rec_bytes or repr(value) in recovered_text
        if value in rec_strings:
            return True
        return len(value) >= 2 and (value in recovered_text
                                    or repr(value) in recovered_text)

    def in_report(lit: dict) -> bool:
        value = lit["value"]
        candidates = []
        if lit["kind"] == "str":
            candidates = [value]
        else:
            for encoding in ("utf-8", "utf-16-le"):
                try:
                    candidates.append(value.decode(encoding))
                except UnicodeDecodeError:
                    pass
            candidates.append(repr(value))
        for candidate in candidates:
            if candidate in rep_set:
                return True
            if len(candidate) >= 4 and candidate in rep_joined:
                return True
        return False

    def bucket(key: str) -> dict:
        groups: dict[str, dict] = {}
        for lit in literals:
            group = groups.setdefault(lit[key], {
                "expected": 0, "found_in_source": 0, "found_in_report": 0,
                "missing_in_source": [], "missing_in_report": []})
            group["expected"] += 1
            if in_source(lit):
                group["found_in_source"] += 1
            elif len(group["missing_in_source"]) < 10:
                group["missing_in_source"].append(repr(lit["value"])[:120])
            if in_report(lit):
                group["found_in_report"] += 1
            elif len(group["missing_in_report"]) < 10:
                group["missing_in_report"].append(repr(lit["value"])[:120])
        for group in groups.values():
            group["source_ratio"] = _ratio(group["found_in_source"],
                                           group["expected"])
            group["report_ratio"] = _ratio(group["found_in_report"],
                                           group["expected"])
        return dict(sorted(groups.items()))

    total = len(literals)
    found_source = sum(1 for lit in literals if in_source(lit))
    found_report = sum(1 for lit in literals if in_report(lit))
    str_total = sum(1 for lit in literals if lit["kind"] == "str")
    return {
        "status": "ok" if found_source == total else
                  ("partial" if found_source else "failed"),
        "expected": total,
        "expected_str": str_total,
        "expected_bytes": total - str_total,
        "occurrences": sum(lit["occurrences"] for lit in literals),
        "found_in_source": found_source,
        "found_in_report": found_report,
        "source_ratio": _ratio(found_source, total),
        "report_ratio": _ratio(found_report, total),
        "report_sources": rep_sources,
        "report_strings_total": len(rep_values),
        "by_script": bucket("script"),
        "by_encoding": bucket("encoding"),
        "missing_in_source": [repr(lit["value"])[:120] for lit in literals
                              if not in_source(lit)][:20],
        "missing_in_report": [repr(lit["value"])[:120] for lit in literals
                              if not in_report(lit)][:20],
        "detail": "unique str/bytes literals from source AST (docstrings "
                  "and f-string fragments included); recovered source and "
                  "strings report measured separately",
    }


def _signature_of(func) -> str:
    args = func.args
    params = [a.arg for a in getattr(args, "posonlyargs", [])]
    params += [a.arg for a in args.args]
    if args.vararg:
        params.append("*" + args.vararg.arg)
    params += [a.arg for a in args.kwonlyargs]
    if args.kwarg:
        params.append("**" + args.kwarg.arg)
    return "(" + ", ".join(params) + ")"


def expected_structure_detail(source: Path, sample_name: str) -> dict:
    """Category -> sorted expected keys, from the fixture source AST."""
    categories: dict[str, list[str]] = {
        "modules": [sample_name], "classes": [], "functions": [],
        "methods": [], "signatures": [], "imports": [], "assignments": [],
    }
    if not source.is_file():
        return categories
    tree = ast.parse(source.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Import):
            categories["imports"].extend(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                categories["imports"].append(node.module)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) \
                else [node.target]
            for target in targets:
                for sub in ast.walk(target):
                    if isinstance(sub, ast.Name) and \
                            isinstance(sub.ctx, ast.Store):
                        categories["assignments"].append(sub.id)

    def visit(node: ast.AST, prefix: str, in_class: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = prefix + child.name
                categories["methods" if in_class else "functions"].append(
                    qualname)
                categories["signatures"].append(
                    qualname + _signature_of(child))
                visit(child, qualname + ".", False)
            elif isinstance(child, ast.ClassDef):
                qualname = prefix + child.name
                categories["classes"].append(qualname)
                visit(child, qualname + ".", True)
            else:
                visit(child, prefix, in_class)

    visit(tree, "", False)
    return {key: sorted(set(values)) for key, values in categories.items()}


def structure_detail_layer(source: Path, sample_name: str,
                           recovered_py: list[Path],
                           constants_found: int,
                           constants_expected: int) -> dict:
    expected = expected_structure_detail(source, sample_name)
    # Recovered inventory, same category definitions.
    got: dict[str, set] = {key: set() for key in expected}
    stems = {p.stem for p in recovered_py}
    if stems & {sample_name, "main", "__main__"}:
        got["modules"].add(sample_name)
    for path in recovered_py:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8",
                                            errors="replace"))
        except SyntaxError:
            continue
        for node in tree.body:
            if isinstance(node, ast.Import):
                got["imports"].update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    got["imports"].add(node.module)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) \
                    else [node.target]
                for target in targets:
                    for sub in ast.walk(target):
                        if isinstance(sub, ast.Name) and \
                                isinstance(sub.ctx, ast.Store):
                            got["assignments"].add(sub.id)

        def visit(node: ast.AST, prefix: str, in_class: bool) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef,
                                      ast.AsyncFunctionDef)):
                    qualname = prefix + child.name
                    got["methods" if in_class else "functions"].add(qualname)
                    got["signatures"].add(qualname + _signature_of(child))
                    visit(child, qualname + ".", False)
                elif isinstance(child, ast.ClassDef):
                    qualname = prefix + child.name
                    got["classes"].add(qualname)
                    visit(child, qualname + ".", True)
                else:
                    visit(child, prefix, in_class)

        visit(tree, "", False)

    categories: dict[str, dict] = {}
    total_found = total_expected = 0
    for key, keys in expected.items():
        # A recovered bare name also satisfies a qualname expectation
        # only for classes/functions/methods (nesting may be flattened);
        # signatures must match qualname+params or bare name+params.
        found = []
        for item in keys:
            bare = item.rsplit(".", 1)[-1]
            if item in got[key] or bare in got[key] or \
                    (key == "signatures" and any(
                        sig.endswith("." + item) or
                        sig.rsplit(".", 1)[-1] == bare
                        for sig in got[key])):
                found.append(item)
        categories[key] = {
            "found": len(found), "expected": len(keys),
            "ratio": _ratio(len(found), len(keys)),
            "missing": [k for k in keys if k not in found][:20],
        }
        total_found += len(found)
        total_expected += len(keys)
    categories["constants"] = {
        "found": constants_found, "expected": constants_expected,
        "ratio": _ratio(constants_found, constants_expected),
        "missing": [],
    }
    total_found += constants_found
    total_expected += constants_expected
    return {
        "status": "ok" if total_expected and total_found == total_expected
                  else ("partial" if total_found else "failed"),
        "categories": categories,
        "found": total_found, "expected": total_expected,
        "ratio": _ratio(total_found, total_expected),
        "detail": "count-weighted overall; per-category denominators in "
                  "categories (see meta.denominators)",
    }


DENOMINATORS = {
    "constants": "unique str/int/float literals of length>=2 in fixture "
                 "source AST (legacy layer, unchanged)",
    "strings": "unique str+bytes literals in fixture source AST, "
               "docstrings and f-string fragments included, empty and "
               "single-char included; by_script = dominant writing "
               "system (latin = en/fr/es/de/... not split by guess); "
               "by_encoding = ascii/bmp-non-ascii/astral/control or "
               "bytes-utf8/bytes-utf16/bytes-binary/bytes-empty; "
               "found_in_source and found_in_report measured separately",
    "structure_detail": "modules=1 fixture module; classes/functions/"
                        "methods by qualname; signatures by qualname + "
                        "parameter-name sequence; imports by dotted "
                        "module; assignments = module-level target "
                        "names; constants = legacy constants denominator; "
                        "overall ratio is count-weighted",
    "bodies": "every def in fixture source by qualname",
    "behavior": "declared scenarios per sample; stdout+stderr+exit+"
                "side-effect files exact after declared normalisation",
    "architecture": "ELF e_machine / PE machine / Mach-O cputype / "
                    "module filename tag; non-host arch behavior skipped "
                    "with named reason",
}


def measure_sample(sample: dict, out_root: Path, timeout: int,
                   skip_behavior: bool, behavior_timeout: int = 60) -> dict:
    result: dict = {
        "name": sample["name"],
        "mode": sample["mode"],
        "path": str(sample["path"].relative_to(ROOT)) if sample["path"].is_relative_to(ROOT)
        else str(sample["path"]),
        "exists": sample["exists"],
        "bytes": sample["bytes"],
        "arch": sample.get("arch"),
        "layers": {},
    }
    layers = result["layers"]

    # Independent expectations always computed (works before tool exists).
    constants = expected_constants(sample["source"])
    structure = expected_structure(sample["source"])
    functions = expected_functions(sample["source"])
    literals = expected_string_literals(sample["source"])
    detail_expected = expected_structure_detail(sample["source"],
                                                sample["name"])
    result["expected"] = {
        "constants": len(constants),
        **{k: len(v) for k, v in structure.items()},
        "function_defs": len(functions),
        "string_literals": len(literals),
        "string_literals_str": sum(1 for lit in literals
                                   if lit["kind"] == "str"),
        "string_literals_bytes": sum(1 for lit in literals
                                     if lit["kind"] == "bytes"),
        "structure_detail": {k: len(v) for k, v in detail_expected.items()},
    }

    if not sample["exists"]:
        for layer in LAYERS:
            layers[layer] = {"status": "skipped",
                             "detail": "sample not built (fixtures/build artifact missing)"}
        return result

    arch_suffix = f"-{sample['arch']}" if sample.get("arch") and \
        sample["arch"] != host_arch() else ""
    out_dir = out_root / f"{sample['name']}-{sample['mode']}{arch_suffix}"
    cmd, env = tool_command()
    run = run_capture(
        cmd + ["-i", str(sample["path"]), "-o", str(out_dir)], timeout, env=env
    )
    # Recovered user modules live at the top level; extracted stdlib
    # bytecode/sources under subdirectories must not inflate the layers.
    recovered_py = sorted(out_dir.glob("*.py")) if out_dir.is_dir() else []
    if not recovered_py and out_dir.is_dir():
        recovered_py = sorted(
            p for p in out_dir.rglob("*.py") if "__pycache__" not in p.parts
        )
    recovered_all = sorted(p for p in out_dir.rglob("*") if p.is_file()) if out_dir.is_dir() else []
    reports = [p for p in recovered_all if p.suffix == ".json"]
    layers["detection"] = {
        "status": "ok" if run["status"] == "ok" and out_dir.is_dir() else "failed",
        "tool_status": run["status"],
        "returncode": run["returncode"],
        "seconds": run["seconds"],
        "recovered_files": len(recovered_all),
        "recovered_py": len(recovered_py),
        "json_reports": [str(p.relative_to(out_dir)) for p in reports],
        "stderr_tail": run["stderr_tail"][-500:],
    }

    if sample["mode"] == "onefile":
        layers["onefile"] = {
            "status": "ok" if recovered_py else "failed",
            "detail": f"{len(recovered_py)} recovered .py file(s) from onefile payload"
            if recovered_py else "no recovered .py; payload unpacking not evidenced",
        }
    else:
        layers["onefile"] = {"status": "n/a", "detail": f"mode is {sample['mode']}"}

    # Constants must appear in recovered Python, not merely in a report
    # that quotes them back.
    recovered_text = "\n".join(
        p.read_text(encoding="utf-8", errors="replace") for p in recovered_py
    )
    # A recovered literal may be rendered escaped (repr) rather than
    # verbatim -- e.g. a multi-line docstring.  Either form counts.
    def _present(c):
        return c in recovered_text or repr(c) in recovered_text

    found = [c for c in constants if _present(c)]

    def _script(text_value: str) -> str:
        if re.search(r"[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff\ufb50-\ufdff\ufe70-\ufeff]", text_value):
            return "arabic"
        if re.search(r"[A-Za-z]", text_value):
            return "english"
        return "other"

    by_script = {}
    for script in ("arabic", "english", "other"):
        group = [c for c in constants if _script(c) == script]
        group_found = [c for c in group if _present(c)]
        by_script[script] = {
            "found": len(group_found),
            "expected": len(group),
            "missing": [c for c in group if not _present(c)][:20],
        }
    layers["constants"] = {
        "status": "ok" if constants and len(found) == len(constants) else
                  ("partial" if found else "failed"),
        "found": len(found),
        "expected": len(constants),
        "missing": [c for c in constants if not _present(c)][:20],
        # Arabic-script vs Latin-script vs other (numbers/symbols)
        # constants, counted separately; a constant containing both
        # scripts counts as arabic.
        "by_script": by_script,
    }

    py_text = recovered_text
    found_funcs = [f for f in structure["functions"]
                   if re.search(rf"^\s*(async\s+)?def\s+{re.escape(f)}\b", py_text, re.M)]
    found_classes = [c for c in structure["classes"]
                     if re.search(rf"^\s*class\s+{re.escape(c)}\b", py_text, re.M)]
    total_struct = len(structure["functions"]) + len(structure["classes"])
    found_struct = len(found_funcs) + len(found_classes)
    layers["structure"] = {
        "status": "ok" if total_struct and found_struct == total_struct else
                  ("partial" if found_struct else "failed"),
        "functions_found": len(found_funcs),
        "functions_expected": len(structure["functions"]),
        "classes_found": len(found_classes),
        "classes_expected": len(structure["classes"]),
        "missing": sorted(set(structure["functions"]) - set(found_funcs))
        + sorted(set(structure["classes"]) - set(found_classes)),
    }

    layers["strings"] = strings_layer(sample["source"], recovered_py,
                                      recovered_text, reports, out_dir)
    layers["structure_detail"] = structure_detail_layer(
        sample["source"], sample["name"], recovered_py,
        len(found), len(constants))
    layers["attribution"] = attribution_layer(reports, functions)
    layers["bodies"] = bodies_layer(recovered_py, functions, out_dir)

    compile_ok, compile_fail = 0, []
    for path in recovered_py:
        try:
            # Bytecode to a throwaway temp file: never write __pycache__
            # into the recovered tree (pollutes it and can exhaust a
            # small tmpfs when the output root lives there).
            with tempfile.TemporaryDirectory(prefix="nd-pycompile-") as tmp:
                py_compile.compile(str(path), cfile=str(Path(tmp) / "out.pyc"),
                                   doraise=True)
            compile_ok += 1
        except py_compile.PyCompileError as exc:
            compile_fail.append(f"{path.name}: {exc.msg if hasattr(exc, 'msg') else exc}")
        except OSError as exc:
            compile_fail.append(f"{path.name}: {type(exc).__name__}: {exc}")
    layers["py_compile"] = {
        "status": "ok" if recovered_py and not compile_fail else
                  ("partial" if compile_ok else "failed"),
        "compiled": compile_ok,
        "total": len(recovered_py),
        "failures": compile_fail[:10],
    }

    if skip_behavior:
        layers["behavior"] = {"status": "skipped", "detail": "--skip-behavior"}
    elif sample["mode"] != "module" and sample.get("arch") and \
            host_arch() and sample["arch"] != host_arch():
        layers["behavior"] = {
            "status": "skipped",
            "detail": f"artifact arch {sample['arch']} != host arch "
                      f"{host_arch()}; original cannot run here, static "
                      "layers above still measured",
        }
    else:
        layers["behavior"] = behavior_layer(
            sample, recovered_py, out_dir, min(timeout, behavior_timeout))
    return result


def print_table(results: list[dict]) -> None:
    header = f"{'sample':<28} {'arch':<8} {'detect':<8} {'onefile':<8} " \
             f"{'consts':<10} {'strings s/r':<16} {'struct':<10} " \
             f"{'sdetail':<12} {'attrib':<12} {'bodies':<14} " \
             f"{'compile':<10} {'behavior':<10}"
    print(header)
    print("-" * len(header))
    for r in results:
        layers = r["layers"]

        def cell(layer: str, frac: tuple[str, str] | None = None) -> str:
            info = layers[layer]
            if frac and info.get(frac[1]):
                return f"{info.get(frac[0], 0)}/{info[frac[1]]}"
            return info["status"]

        struct_frac = None
        if layers["structure"].get("functions_expected") is not None:
            s = layers["structure"]
            struct_frac = (f"{s['functions_found'] + s['classes_found']}/"
                           f"{s['functions_expected'] + s['classes_expected']}")
        attrib = layers["attribution"]
        attrib_cell = (f"{attrib['attributed']}/{attrib['total']}"
                       if attrib.get("total") else attrib["status"])
        bodies = layers["bodies"]
        bodies_cell = (f"{bodies.get('recovered', 0)}+{bodies.get('partial', 0)}p/"
                       f"{bodies['expected_total']}"
                       if bodies.get("expected_total") else bodies["status"])
        strings = layers.get("strings") or {}
        strings_cell = (
            f"{strings['found_in_source']}/{strings['expected']} "
            f"{strings['found_in_report']}/{strings['expected']}"
            if strings.get("expected") else strings.get("status", "-"))
        sdetail = layers.get("structure_detail") or {}
        sdetail_cell = (f"{sdetail['found']}/{sdetail['expected']}"
                        if sdetail.get("expected")
                        else sdetail.get("status", "-"))
        print(
            f"{r['name'] + ' (' + r['mode'] + ')':<28} "
            f"{(r.get('arch') or '-'):<8} "
            f"{layers['detection']['status']:<8} "
            f"{layers['onefile']['status']:<8} "
            f"{cell('constants', ('found', 'expected')):<10} "
            f"{strings_cell:<16} "
            f"{(struct_frac or layers['structure']['status']):<10} "
            f"{sdetail_cell:<12} "
            f"{attrib_cell:<12} "
            f"{bodies_cell:<14} "
            f"{cell('py_compile', ('compiled', 'total')):<10} "
            f"{layers['behavior']['status']:<10}"
        )
    for r in results:
        for layer, info in r["layers"].items():
            if info["status"] in ("failed", "partial", "skipped", "unavailable",
                                  "nondeterministic-original"):
                detail = info.get("detail") or info.get("stderr_tail", "").strip().splitlines()
                detail = detail[-1] if isinstance(detail, list) and detail else detail
                print(f"  note {r['name']} ({r['mode']}) {layer}: {info['status']}"
                      + (f" -- {detail}" if detail else ""))
                diff = info.get("first_stdout_diff")
                if diff:
                    print(f"       first stdout diff line {diff['line']}: "
                          f"original={diff['original']!r} "
                          f"recovered={diff['recovered']!r}")
                first = info.get("first_difference")
                if first:
                    print(f"       first difference [{first.get('scenario')}] "
                          f"{first.get('kind')}: {first.get('reason')}")
                if layer == "behavior" and info.get("scenarios_total"):
                    print(f"       scenarios equal: "
                          f"{info.get('scenarios_equal')}/"
                          f"{info.get('scenarios_total')}")
                if layer == "constants" and info.get("by_script"):
                    bs = info["by_script"]
                    print("       constants by script: "
                          + ", ".join(f"{k} {v['found']}/{v['expected']}"
                                      for k, v in bs.items()))
                if layer == "strings" and info.get("by_script"):
                    print("       strings by script (source/report): "
                          + ", ".join(
                              f"{k} {v['found_in_source']}/"
                              f"{v['found_in_report']}/{v['expected']}"
                              for k, v in info["by_script"].items()))
                if layer == "structure_detail" and info.get("categories"):
                    print("       structure detail: "
                          + ", ".join(
                              f"{k} {v['found']}/{v['expected']}"
                              for k, v in info["categories"].items()))


def summarise(results: list[dict]) -> dict:
    summary: dict = {}
    for layer in LAYERS:
        statuses: dict[str, int] = {}
        for r in results:
            status = r["layers"][layer]["status"]
            statuses[status] = statuses.get(status, 0) + 1
        summary[layer] = statuses
    bodies = [r["layers"]["bodies"] for r in results
              if r["layers"]["bodies"].get("expected_total")]
    if bodies:
        summary["bodies_totals"] = {
            key: sum(b.get(key, 0) for b in bodies)
            for key in ("recovered", "partial", "not_implemented", "missing",
                        "expected_total")
        }
    behavior = [r["layers"]["behavior"] for r in results
                if r["layers"]["behavior"].get("scenarios_total")]
    if behavior:
        summary["behavior_scenarios"] = {
            "equal": sum(b.get("scenarios_equal", 0) for b in behavior),
            "total": sum(b.get("scenarios_total", 0) for b in behavior),
        }
    constants = [r["layers"]["constants"] for r in results
                 if r["layers"]["constants"].get("by_script")]
    if constants:
        summary["constants_by_script"] = {
            script: {
                "found": sum(c["by_script"][script]["found"] for c in constants),
                "expected": sum(c["by_script"][script]["expected"]
                                for c in constants),
            }
            for script in ("arabic", "english", "other")
        }
        summary["constants_totals"] = {
            "found": sum(c["found"] for c in constants),
            "expected": sum(c["expected"] for c in constants),
        }
        summary["constants_totals"]["ratio"] = _ratio(
            summary["constants_totals"]["found"],
            summary["constants_totals"]["expected"])

    def _bucket_totals(layer: str, field: str) -> dict:
        totals: dict[str, dict] = {}
        for r in results:
            for key, group in (r["layers"].get(layer) or {}).get(
                    field, {}).items():
                entry = totals.setdefault(key, {
                    "expected": 0, "found_in_source": 0,
                    "found_in_report": 0})
                for stat in entry:
                    entry[stat] += group.get(stat, 0)
        for entry in totals.values():
            entry["source_ratio"] = _ratio(entry["found_in_source"],
                                           entry["expected"])
            entry["report_ratio"] = _ratio(entry["found_in_report"],
                                           entry["expected"])
        return dict(sorted(totals.items()))

    strings = [r["layers"]["strings"] for r in results
               if (r["layers"].get("strings") or {}).get("expected")]
    if strings:
        summary["strings_totals"] = {
            "expected": sum(s["expected"] for s in strings),
            "expected_str": sum(s["expected_str"] for s in strings),
            "expected_bytes": sum(s["expected_bytes"] for s in strings),
            "found_in_source": sum(s["found_in_source"] for s in strings),
            "found_in_report": sum(s["found_in_report"] for s in strings),
        }
        summary["strings_totals"]["source_ratio"] = _ratio(
            summary["strings_totals"]["found_in_source"],
            summary["strings_totals"]["expected"])
        summary["strings_totals"]["report_ratio"] = _ratio(
            summary["strings_totals"]["found_in_report"],
            summary["strings_totals"]["expected"])
        summary["strings_by_script"] = _bucket_totals("strings", "by_script")
        summary["strings_by_encoding"] = _bucket_totals("strings",
                                                        "by_encoding")

    detail = [r["layers"]["structure_detail"] for r in results
              if (r["layers"].get("structure_detail") or {}).get("expected")]
    if detail:
        categories: dict[str, dict] = {}
        for entry in detail:
            for key, group in entry["categories"].items():
                agg = categories.setdefault(key, {"found": 0,
                                                  "expected": 0})
                agg["found"] += group["found"]
                agg["expected"] += group["expected"]
        for agg in categories.values():
            agg["ratio"] = _ratio(agg["found"], agg["expected"])
        summary["structure_detail"] = {
            "categories": categories,
            "found": sum(d["found"] for d in detail),
            "expected": sum(d["expected"] for d in detail),
        }
        summary["structure_detail"]["ratio"] = _ratio(
            summary["structure_detail"]["found"],
            summary["structure_detail"]["expected"])

    def _rollup(key_of) -> dict:
        groups: dict[str, list[dict]] = {}
        for r in results:
            groups.setdefault(key_of(r), []).append(r)
        rollup = {}
        for key, members in sorted(groups.items()):
            built = [r for r in members if r["exists"]]
            entry = {
                "samples": len(members), "built": len(built),
                "detection_ok": sum(
                    1 for r in built
                    if r["layers"]["detection"]["status"] == "ok"),
                "behavior_equal": sum(
                    (r["layers"]["behavior"].get("scenarios_equal") or 0)
                    for r in built),
                "behavior_total": sum(
                    (r["layers"]["behavior"].get("scenarios_total") or 0)
                    for r in built),
                "strings_expected": sum(
                    (r["layers"].get("strings") or {}).get("expected", 0)
                    for r in built),
                "strings_found_in_source": sum(
                    (r["layers"].get("strings") or {}).get(
                        "found_in_source", 0) for r in built),
                "strings_found_in_report": sum(
                    (r["layers"].get("strings") or {}).get(
                        "found_in_report", 0) for r in built),
                "structure_found": sum(
                    (r["layers"].get("structure_detail") or {}).get(
                        "found", 0) for r in built),
                "structure_expected": sum(
                    (r["layers"].get("structure_detail") or {}).get(
                        "expected", 0) for r in built),
                "bodies_recovered": sum(
                    (r["layers"]["bodies"].get("recovered") or 0)
                    for r in built),
                "bodies_partial": sum(
                    (r["layers"]["bodies"].get("partial") or 0)
                    for r in built),
                "bodies_expected": sum(
                    (r["layers"]["bodies"].get("expected_total") or 0)
                    for r in built),
            }
            entry["strings_source_ratio"] = _ratio(
                entry["strings_found_in_source"], entry["strings_expected"])
            entry["strings_report_ratio"] = _ratio(
                entry["strings_found_in_report"], entry["strings_expected"])
            entry["structure_ratio"] = _ratio(entry["structure_found"],
                                              entry["structure_expected"])
            rollup[key] = entry
        return rollup

    summary["by_sample"] = _rollup(lambda r: r["name"])
    summary["by_mode"] = _rollup(lambda r: r["mode"])
    summary["by_arch"] = _rollup(lambda r: r.get("arch") or "unknown")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sample", action="append", metavar="NAME",
                        help="fixture stem (repeatable); default: "
                             + " ".join(DEFAULT_SAMPLES))
    parser.add_argument("--timeout", type=int, default=600, help="per-tool-run seconds")
    parser.add_argument("--behavior-timeout", type=int, default=60,
                        help="per original/recovered run seconds")
    parser.add_argument("--out", type=Path, default=None,
                        help="recovered-output root (default: temp dir)")
    parser.add_argument("--json", type=Path, default=ROOT / "docs" / "reports" / "measure.json",
                        help="where to write the JSON report")
    parser.add_argument("--skip-behavior", action="store_true")
    args = parser.parse_args(argv)

    names = args.sample or list(DEFAULT_SAMPLES)
    out_root = (args.out or Path(tempfile.mkdtemp(prefix="nuitka-measure-"))).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    print(f"recovered output root: {out_root}")

    results = []
    for sample in discover_samples(names):
        print(f"[measure] {sample['name']} ({sample['mode']}) "
              f"{'exists' if sample['exists'] else 'NOT BUILT'}", flush=True)
        results.append(measure_sample(sample, out_root, args.timeout,
                                      args.skip_behavior, args.behavior_timeout))

    print()
    print_table(results)
    payload = {
        "meta": {
            "measure_layers": list(LAYERS),
            "samples": names,
            "behavior_env_pinned": BEHAVIOR_ENV,
            "behavior_scenarios": {
                name: BEHAVIOR_SCENARIOS.get(name, [DEFAULT_BEHAVIOR_SCENARIO])
                for name in names
            },
            "behavior_normalisation": "hex addresses and known output/source/"
                                      "root/working-directory paths only; "
                                      "stdout, stderr, exit code and "
                                      "side-effect files (relative names + "
                                      "sha256) otherwise exact; same argv+env "
                                      "both sides, separate temp working "
                                      "directories, original run twice per "
                                      "scenario",
            "constants_by_script": "arabic = contains Arabic-script "
                                   "characters (mixed counts as arabic), "
                                   "english = Latin letters only, other = "
                                   "numbers/symbols",
            "denominators": DENOMINATORS,
            "host_arch": host_arch(),
            "note": "Layers that cannot run declare unavailable/skipped with "
                    "a reason instead of 0. Re-run after merging "
                    "attribution/bodies for before/after on identical layers.",
        },
        "summary": summarise(results),
        "samples": results,
    }
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"\nJSON report: {args.json}")
    hard_failures = sum(
        1 for r in results if r["exists"] and r["layers"]["detection"]["status"] == "failed"
    )
    return 1 if hard_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
