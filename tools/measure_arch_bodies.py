#!/usr/bin/env python3
"""Per-architecture body-recovery measurement on cross fixtures.

For each architecture, runs the real pipeline (detect -> native ->
constants -> attribution -> bodies) on the cross-compiled Nuitka
fixtures built by tools/build_cross_fixtures.py and reports:

- converted: attributed functions that produced body lines, and how
  many of those are fully recovered (``recovered=True``);
- compiles: bodies whose lines compile as Python (module bodies as
  a module, function bodies wrapped in a ``def`` with the recovered
  argument names);
- behavioural: recovered pure functions/methods executed against
  the original fixture source on deterministic scenarios (this
  executes the recovered Python, not the target binary -- there is
  no target Python in this environment);
- undefined synthetic names in the emitted lines (AST name loads
  that are neither arguments, assignments, builtins, module globals
  nor the declared ``__nuitka_unknown__`` placeholder).

Usage: python3 tools/measure_arch_bodies.py [--json]
"""

from __future__ import annotations

import ast
import builtins
import importlib.util
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from nuitka_decompiler.attribute import attribute_functions  # noqa: E402
from nuitka_decompiler.bodies import recover_bodies  # noqa: E402
from nuitka_decompiler.constants import CodeRecord, locate_and_parse  # noqa: E402
from nuitka_decompiler.detect import detect_format  # noqa: E402
from nuitka_decompiler.native import analyze_native  # noqa: E402

FIXTURES = {
    "x86_64": ["sample_app.x86_64.so", "bodies_cases.x86_64.so"],
    "aarch64": ["sample_app.aarch64.so", "bodies_cases.aarch64.so"],
    "arm32": ["sample_app.armv7-android.so",
              "bodies_cases.armv7-android.so"],
    "x86": ["sample_app.i686-android.so",
            "bodies_cases.i686-android.so"],
}

# Deterministic scenarios: qualname -> list of argument tuples.
# Methods get a freshly built original object prepended at runtime.
SCENARIOS = {
    "sample_app": {
        "classify": [(-5,), (0,), (7,)],
        "total": [([1, 2, 3, 5, 8],), ([],)],
        "countdown": [(3,), (0,)],
        "safe_divide": [(10, 2), (1, 0)],
        "Calculator.add": [(2,), (-40,)],
        "Calculator.describe": [()],
    },
    "bodies_cases": {
        "arithmetic": [(7, 2), (5, 0)],
        "compare_all": [(3, 5), (5, 5)],
        "grade": [(95,), (80,), (65,), (55,), (10,)],
        "sign_label": [(4,), (3,), (-2,), (0,)],
        "sum_evens": [(10,), (30,)],
        "countdown_sum": [(5,), (0,)],
        "nested_loops": [(2, 3)],
        "safe_parse": [("42",), ("x",), (None,)],
        "divide_or_default": [(7, 2), (7, 0)],
        "word_stats": [(["سلام", "نور", "قمر"],)],
        "transform_numbers": [([1, 2, 3, 4],)],
        "describe_value": [(True,), (3,), (1.5,), ("نص",), ([1],),
                           ({"a": 1},), (None,)],
        "make_greeting": [("أحمد",)],
        "mixed_returns": [(0,), (1,), (2,), (3,), (4,), (9,)],
        "BankAccount.deposit": [(50,), (-1,)],
        "BankAccount.withdraw": [(30,), (999,)],
        "BankAccount.summary": [()],
        "SavingsAccount.apply_interest": [()],
    },
}

_PLACEHOLDERS = {"__nuitka_unknown__", "__code__", "__tstate__",
                 "__pars__", "__function__", "_nuitka_next_value"}


def _load_source(module: str):
    path = ROOT / "fixtures" / "src" / f"{module}.py"
    spec = importlib.util.spec_from_file_location(
        f"_orig_{module}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _code_records(consts, module):
    records = {}
    for section in consts.get("sections") or []:
        if section.get("name") != module:
            continue
        for const in section.get("constants") or []:
            if isinstance(const, CodeRecord):
                records[const.qualname] = const
    return records


def _wrap(lines, arg_names, is_module):
    if is_module:
        return "\n".join(lines) + "\n"
    params = ", ".join(arg_names) if arg_names else ""
    body = "\n".join("    " + line if line.strip() else line
                     for line in lines) or "    pass"
    return f"def _recovered({params}):\n{body}\n"


def _undefined_names(lines, arg_names, globals_ns):
    try:
        tree = ast.parse("\n".join(lines))
    except SyntaxError:
        return {"<syntax error>"}
    assigned = set(arg_names) | _PLACEHOLDERS
    loaded = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Store):
                assigned.add(node.id)
            else:
                loaded.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            assigned.add(node.name)
        elif isinstance(node, ast.arg):
            assigned.add(node.arg)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assigned.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                assigned.add(alias.asname or alias.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            assigned.add(node.name)
    known = assigned | set(dir(builtins)) | set(globals_ns)
    return {name for name in loaded - known
            if not name.startswith(("_tmp_", "_v_"))}


def _run_scenarios(module, bodies, records, orig):
    """Behavioural equivalence of recovered bodies vs the source."""
    passed = failed = 0
    failures = []
    for qualname, cases in SCENARIOS.get(module, {}).items():
        body = bodies.get((module, qualname))
        record = records.get(qualname)
        if not body or not body.get("lines") or record is None:
            failed += len(cases)
            failures.append(f"{qualname}: no recovered body")
            continue
        arg_names = list(record.arg_names[:record.arg_count])
        source = _wrap(body["lines"], arg_names, False)
        namespace = dict(vars(orig))
        namespace["__nuitka_unknown__"] = (
            lambda *a, **k: (_ for _ in ()).throw(
                NotImplementedError("unknown placeholder")))
        try:
            exec(compile(source, f"<{qualname}>", "exec"), namespace)
            recovered = namespace["_recovered"]
        except Exception as exc:  # noqa: BLE001 - measurement
            failed += len(cases)
            failures.append(f"{qualname}: exec {type(exc).__name__}")
            continue
        # Original callable (method -> unbound via the class).
        if "." in qualname:
            cls_name, meth = qualname.split(".", 1)
            cls = getattr(orig, cls_name)
            original = getattr(cls, meth)

            def make_obj():
                if cls_name == "Calculator":
                    return cls(40)
                if cls_name == "SavingsAccount":
                    return cls("سارة", 1000, 0.05)
                return cls("سارة", 100)
        else:
            original = getattr(orig, qualname)
            make_obj = None
        for args in cases:
            try:
                if make_obj is not None:
                    expected = original(make_obj(), *args)
                    got = recovered(make_obj(), *args)
                else:
                    expected = original(*args)
                    got = recovered(*args)
                ok = expected == got and type(expected) is type(got)
            except Exception as exc:  # noqa: BLE001 - measurement
                ok = False
                failures.append(
                    f"{qualname}{args}: {type(exc).__name__}: {exc}")
            if ok:
                passed += 1
            else:
                failed += 1
                if len(failures) < 40:
                    failures.append(f"{qualname}{args}: mismatch")
    return passed, failed, failures


def measure_file(path: Path) -> dict:
    data = path.read_bytes()
    fmt = detect_format(data, str(path))
    native = analyze_native(str(path), data, fmt)
    consts = locate_and_parse(data, fmt)
    attr = attribute_functions(data, fmt, native,
                               consts.get("sections") or [])
    t0 = time.time()
    result = recover_bodies(data, fmt, native, attr, consts, jobs=1)
    elapsed = time.time() - t0
    bodies = result.get("bodies") or {}
    module = path.name.split(".")[0]
    records = _code_records(consts, module)
    orig = _load_source(module)
    converted = recovered = compiles = 0
    undefined = {}
    for (mod, qualname), body in bodies.items():
        lines = body.get("lines") or []
        if not lines:
            continue
        converted += 1
        if body.get("recovered"):
            recovered += 1
        record = records.get(qualname)
        arg_names = list(record.arg_names[:record.arg_count]) \
            if record else []
        try:
            compile(_wrap(lines, arg_names,
                          qualname == "<module>"),
                    f"<{qualname}>", "exec")
            compiles += 1
        except SyntaxError:
            pass
        bad = _undefined_names(lines, arg_names, vars(orig))
        if bad:
            undefined[qualname] = sorted(bad)
    passed, failed, failures = _run_scenarios(
        module, bodies, records, orig)
    return {
        "file": path.name,
        "arch": fmt.get("arch_canonical") or fmt.get("arch"),
        "attributed": len(bodies),
        "converted": converted,
        "recovered": recovered,
        "compiles": compiles,
        "behavioural_pass": passed,
        "behavioural_fail": failed,
        "behavioural_failures": failures[:12],
        "undefined_names": undefined,
        "seconds": round(elapsed, 2),
        "available": bool(result.get("available")),
        "reason": result.get("reason"),
    }


def main() -> int:
    as_json = "--json" in sys.argv
    cross = ROOT / "fixtures" / "build" / "cross"
    report = {}
    for arch, names in FIXTURES.items():
        rows = []
        for name in names:
            path = cross / name
            if not path.exists():
                rows.append({"file": name, "missing": True})
                continue
            rows.append(measure_file(path))
        report[arch] = rows
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=1))
        return 0
    for arch, rows in report.items():
        tot = {k: sum(r.get(k, 0) for r in rows if not r.get("missing"))
               for k in ("attributed", "converted", "recovered",
                         "compiles", "behavioural_pass",
                         "behavioural_fail")}
        print(f"== {arch}: converted {tot['converted']}/"
              f"{tot['attributed']} recovered {tot['recovered']}/"
              f"{tot['attributed']} compiles {tot['compiles']}/"
              f"{tot['converted']} behavioural "
              f"{tot['behavioural_pass']}/"
              f"{tot['behavioural_pass'] + tot['behavioural_fail']}")
        for row in rows:
            if row.get("missing"):
                print(f"   {row['file']}: MISSING (not built)")
                continue
            print(f"   {row['file']}: converted "
                  f"{row['converted']}/{row['attributed']} recovered "
                  f"{row['recovered']} compiles {row['compiles']} "
                  f"behavioural {row['behavioural_pass']}/"
                  f"{row['behavioural_pass'] + row['behavioural_fail']}"
                  f" undefined={row['undefined_names']} "
                  f"({row['seconds']}s)")
            for failure in row["behavioural_failures"]:
                print(f"      ! {failure}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
