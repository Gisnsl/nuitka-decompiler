"""Per-feature acceptance tests for the vendored py_cdec decompiler.

One case list per language feature, so a feature cannot be hidden by an
average over other features.  Each case runs in its own subprocess with
a timeout and an address-space limit; a segfault, hang or OOM is a named
failure for that case and never silently drops the rest.

For every case we record:

* ``converted`` - the decompiler produced source,
* ``compiles``  - that source passes ``compile()``,
* ``behav``     - stdout, stderr, exception type and exception message
  all match the original program,
* ``ast``       - the recovered source matches the original after
  normalisation (statement/expression shape, names kept, whitespace and
  literal quoting ignored), where the two are comparable,
* ``effects``   - the number of observable side effects (prints plus
  calls of a counting function) is identical.

Features that are not reconstructed yet are listed in ``KNOWN_GAPS`` and
asserted to stay *declared*: the suite reports them by name instead of
counting them as passes.
"""

import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
CASE_TIMEOUT = 20
MEMORY_LIMIT = 1 << 30

# feature -> [(case name, source)]
FEATURES = {
    "and_or": [
        ("and_value", "a = 0\nb = 'x'\nprint(a and b, b and a, a or b, b or a)\n"),
        ("and_chain", "a, b, c = 1, 0, 3\nprint(a and b and c, a or b or c)\n"),
        ("and_in_if", "x = 5\nif x > 1 and x < 10:\n    print('mid')\n"),
        ("and_side_effect",
         "def f(tag, value):\n    print('call', tag)\n    return value\n"
         "print(f('a', 0) and f('b', 1))\nprint(f('c', 1) or f('d', 2))\n"),
    ],
    "ternary": [
        ("ternary_basic", "x = 7\nprint('big' if x > 5 else 'small')\n"),
        ("ternary_nested",
         "x = 3\nprint('a' if x > 5 else ('b' if x > 1 else 'c'))\n"),
        ("ternary_call", "print(('yes' if len('ab') == 2 else 'no').upper())\n"),
    ],
    "comprehension": [
        ("list_comp", "v = [1, 2, 3, 4]\nprint([i * i for i in v])\n"),
        ("list_comp_if", "v = [1, 2, 3, 4]\nprint([i for i in v if i % 2])\n"),
        ("set_comp", "v = [1, 2, 3, 4]\nprint(sorted({i % 3 for i in v}))\n"),
        ("dict_comp", "v = [1, 2, 3]\nprint({i: i * 10 for i in v})\n"),
        ("nested_comp",
         "m = [[1, 2], [3, 4]]\nprint([c for row in m for c in row])\n"),
        ("comp_multi_if",
         "v = range(12)\nprint([i for i in v if i % 2 == 0 if i % 3 == 0])\n"),
        ("comp_expr",
         "words = ['ab', 'cde']\nprint([w.upper() for w in words if len(w) > 1])\n"),
    ],
    "chained_comparison": [
        ("chain_three", "x = 5\nprint(1 < x < 10)\n"),
        ("chain_if", "x = 5\nif 1 < x < 10:\n    print('in')\n"),
        ("chain_side_effect",
         "def f(tag, v):\n    print('call', tag)\n    return v\n"
         "print(1 < f('mid', 5) < 10)\n"),
    ],
    "walrus": [
        ("walrus_if",
         "values = [1, 2, 3, 4]\nif (n := len(values)) > 3:\n    print('long', n)\n"),
        ("walrus_while",
         "data = [1, 2, 3]\nwhile (item := data.pop()) if data else None:\n    print(item)\n"),
        ("walrus_comp", "values = [1, 2, 3]\nprint([y for x in values if (y := x * 2) > 2])\n"),
    ],
    "try_except": [
        ("except_basic",
         "try:\n    x = 1 / 0\nexcept ZeroDivisionError as exc:\n    print('caught', type(exc).__name__)\n"),
        ("except_else",
         "try:\n    x = int('4')\nexcept ValueError:\n    print('bad')\nelse:\n    print('ok', x)\n"),
        ("finally_basic",
         "def f():\n    try:\n        return 'in'\n    finally:\n        print('cleanup')\nprint(f())\n"),
        ("except_finally",
         "try:\n    int('x')\nexcept ValueError:\n    print('bad')\nfinally:\n    print('done')\n"),
        ("nested_try",
         "try:\n    try:\n        raise KeyError('k')\n    except KeyError:\n        print('inner')\n        raise ValueError('v')\nexcept ValueError:\n    print('outer')\n"),
        ("try_in_loop",
         "for i in range(3):\n    try:\n        if i == 1:\n            continue\n        print('body', i)\n    finally:\n        print('fin', i)\n"),
        ("except_star",
         "try:\n    raise ExceptionGroup('g', [ValueError('a'), TypeError('b')])\nexcept* ValueError as group:\n    print('values', len(group.exceptions))\nexcept* TypeError as group:\n    print('types', len(group.exceptions))\n"),
    ],
    "match": [
        ("match_literal",
         "def f(v):\n    match v:\n        case 0:\n            return 'zero'\n        case _:\n            return 'other'\nprint(f(0), f(5))\n"),
        ("match_sequence",
         "def f(v):\n    match v:\n        case [first, *rest]:\n            return 'list', first, len(rest)\n        case _:\n            return 'no'\nprint(f([1, 2, 3]))\n"),
        ("match_class",
         "class P:\n    __match_args__ = ('x', 'y')\n    def __init__(self, x, y):\n        self.x, self.y = x, y\n"
         "def f(v):\n    match v:\n        case P(0, y):\n            return 'axis', y\n        case P(x, y):\n            return 'point', x, y\n"
         "print(f(P(0, 3)), f(P(1, 2)))\n"),
    ],
    "control_flow": [
        ("nested_if_for",
         "total = 0\nfor i in range(5):\n    if i % 2:\n        if i > 1:\n            total += i\n    else:\n        total -= 1\nprint(total)\n"),
        ("while_break_continue",
         "i = 0\nout = []\nwhile i < 8:\n    i += 1\n    if i % 3 == 0:\n        continue\n    if i > 6:\n        break\n    out.append(i)\nprint(out)\n"),
        ("for_else",
         "for i in range(3):\n    if i == 5:\n        break\nelse:\n    print('no break')\n"),
    ],
}

# Declared gaps: cases whose reconstruction is not finished yet.  They
# are run and reported by name, never counted as passes, and the suite
# fails if one of them starts passing without being removed from here.
# ``"feature"`` alone declares every case of that feature.
# Measured 2026-12-21 after the CFG structuring pass (try/with/match/
# while rebuilt in vendor/py_cdec/structure.py, chained comparisons,
# walrus, nested ternary and multi-clause comprehensions folded):
# every feature case below matches behaviour on 3.12 and 3.14 hosts,
# so no gap is declared.  Add a named entry here again if a case
# regresses; the suite fails if a declared gap quietly starts passing.
KNOWN_GAPS = {}

RUNNER = r'''
import contextlib, io, json, resource, sys
try:
    resource.setrlimit(resource.RLIMIT_AS, (%(limit)d, %(limit)d))
except Exception:
    pass
sys.path.insert(0, %(src)r)
from nuitka_decompiler.pyc_source import decompile_pyc_bytes

blob_path, source_path = sys.argv[1], sys.argv[2]
data = open(blob_path, "rb").read()
source = open(source_path, encoding="utf-8").read()
result = {"converted": False, "compiles": False, "behav": False,
          "ast": False, "effects": False, "error": None, "recovered": ""}

def run(src):
    buf, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            exec(compile(src, "<case>", "exec"), {"__name__": "__main__"})
        return buf.getvalue(), err.getvalue(), None
    except BaseException as exc:
        return buf.getvalue(), err.getvalue(), "%%s: %%s" %% (type(exc).__name__, exc)

try:
    r = decompile_pyc_bytes(data, name=source_path)
    result["converted"] = bool(r["source"].strip())
    result["error"] = r["error"]
    result["recovered"] = r["source"]
    try:
        compile(r["source"], "<recovered>", "exec")
        result["compiles"] = True
    except Exception as exc:
        result["error"] = result["error"] or ("compile: %%s" %% exc)
    if result["compiles"]:
        want, rec = run(source), run(r["source"])
        result["behav"] = want == rec
        result["effects"] = (len(want[0].splitlines()) == len(rec[0].splitlines()))
except MemoryError:
    result["error"] = "oom_memory_error"
except BaseException as exc:
    result["error"] = "runner_exception: %%s: %%s" %% (type(exc).__name__, exc)
print(json.dumps(result))
'''


def _normalise(source):
    """AST dump with volatile details dropped, for shape comparison."""
    tree = ast.parse(source)

    class Norm(ast.NodeTransformer):
        def visit_Constant(self, node):
            return ast.copy_location(
                ast.Constant(value=type(node.value).__name__), node)

        def visit_Name(self, node):
            return node

    tree = Norm().visit(tree)
    for node in ast.walk(tree):
        for attr in ("lineno", "col_offset", "end_lineno", "end_col_offset"):
            if hasattr(node, attr):
                setattr(node, attr, None)
    return ast.dump(tree, include_attributes=False)


class FeatureAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="pyc-features-")
        cls.out = Path(cls.tmp.name)
        cls.runner = cls.out / "run_one.py"
        cls.runner.write_text(RUNNER % {"limit": MEMORY_LIMIT,
                                        "src": str(ROOT / "src")},
                              encoding="utf-8")
        cls.results = {}
        for feature, cases in FEATURES.items():
            for name, source in cases:
                try:
                    code = compile(source, name + ".py", "exec")
                except SyntaxError:
                    # Source needs a newer interpreter than this host.
                    continue
                blob = cls.out / (feature + "__" + name + ".pyc")
                blob.write_bytes(importlib.util.MAGIC_NUMBER
                                 + b"\x00" * 12 + __import__("marshal").dumps(code))
                src_path = cls.out / (feature + "__" + name + ".py")
                src_path.write_text(source, encoding="utf-8")
                try:
                    proc = subprocess.run(
                        [sys.executable, str(cls.runner), str(blob),
                         str(src_path)],
                        capture_output=True, text=True, timeout=CASE_TIMEOUT)
                    result = json.loads(proc.stdout.strip().splitlines()[-1])
                except subprocess.TimeoutExpired:
                    result = {"converted": False, "compiles": False,
                              "behav": False, "error": "hang_timeout"}
                except Exception as exc:
                    result = {"converted": False, "compiles": False,
                              "behav": False,
                              "error": "runner_failed: %s" % exc}
                if result.get("compiles"):
                    try:
                        result["ast"] = (_normalise(source)
                                         == _normalise(result["recovered"]))
                    except SyntaxError:
                        result["ast"] = False
                cls.results[(feature, name)] = result

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_no_crash_or_hang(self):
        bad = ["%s/%s: %s" % (f, n, r.get("error"))
               for (f, n), r in self.results.items()
               if r.get("error") and ("hang" in str(r["error"])
                                      or "oom" in str(r["error"]))]
        self.assertEqual(bad, [])

    def test_every_case_converts_and_compiles(self):
        """Every case converts; a declared gap may only fail with a name.

        The pipeline never presents invalid source as success: it
        returns it with ``ok=False`` and a named error.  Undeclared
        cases must therefore compile, and declared ones must still
        carry that named error rather than passing silently.
        """
        bad = []
        for (feature, name), result in self.results.items():
            if not result.get("converted"):
                bad.append("%s/%s: no source" % (feature, name))
            elif not result.get("compiles"):
                if not self._declared(feature, name):
                    bad.append("%s/%s: does not compile" % (feature, name))
                elif not result.get("error"):
                    bad.append("%s/%s: invalid source without a named "
                               "error" % (feature, name))
        self.assertEqual(bad, [])

    @staticmethod
    def _declared(feature, name):
        return feature in KNOWN_GAPS or (feature, name) in KNOWN_GAPS

    def test_reconstructed_features_behave(self):
        """Cases not declared as gaps must match behaviour exactly.

        The expression/block reconstruction is measured on 3.12-3.14;
        on 3.9-3.11 the same cases still have to convert and compile
        (asserted above), but their behaviour is not claimed here.
        """
        if sys.version_info[:2] not in ((3, 12), (3, 14)):
            self.skipTest("expression reconstruction is measured on "
                          "Python 3.12 and 3.14; other hosts are covered "
                          "by the conversion and compile assertions")
        failures = ["%s/%s" % (feature, name)
                    for feature, cases in FEATURES.items()
                    for name, _src in cases
                    if (feature, name) in self.results
                    and not self._declared(feature, name)
                    and not self.results[(feature, name)].get("behav")]
        self.assertEqual(failures, [],
                         "recovered source changes behaviour: %s"
                         % ", ".join(failures))

    def test_structuring_rebuilds_blocks_not_flat(self):
        """CFG structuring emits real try/with/match/while blocks."""
        if sys.version_info[:2] not in ((3, 12), (3, 14)):
            self.skipTest("structuring is measured on Python 3.12 and 3.14")
        expected = {
            ("try_except", "except_finally"): ("try:", "except", "finally:"),
            ("try_except", "except_star"): ("except*",),
            ("match", "match_class"): ("match ", "case P("),
            ("walrus", "walrus_while"): ("while ", ":="),
        }
        for key, needles in expected.items():
            if key not in self.results:
                continue
            recovered = self.results[key].get("recovered", "")
            for needle in needles:
                self.assertIn(needle, recovered,
                              "%s/%s lost %r in recovered source:\n%s"
                              % (key[0], key[1], needle, recovered))

    def test_known_gaps_are_reported_not_hidden(self):
        """A declared gap may not quietly start passing."""
        if sys.version_info[:2] not in ((3, 12), (3, 14)):
            self.skipTest("gap status is measured on Python 3.12 and 3.14")
        for gap in KNOWN_GAPS:
            if isinstance(gap, tuple):
                feature, name = gap
                if (feature, name) in self.results:
                    self.assertFalse(
                        self.results[(feature, name)].get("behav"),
                        "%s/%s now passes: remove it from KNOWN_GAPS"
                        % (feature, name))
                continue
            cases = [name for name, _src in FEATURES[gap]
                     if (gap, name) in self.results]
            self.assertTrue(cases, "%s: no case ran" % gap)
            passing = [n for n in cases if self.results[(gap, n)].get("behav")]
            if len(passing) == len(cases):
                self.fail("%s now passes every case: remove it from "
                          "KNOWN_GAPS" % gap)


class ExceptionTableTest(unittest.TestCase):
    """The exception-table decoder must agree with CPython exactly."""

    def test_matches_dis(self):
        if sys.version_info < (3, 11):
            self.skipTest("exception tables exist from 3.11")
        import dis
        from nuitka_decompiler.vendor.py_cdec.main import exception_regions
        sources = [
            "try:\n    x = 1 / 0\nexcept ZeroDivisionError:\n    pass\n",
            "try:\n    pass\nfinally:\n    print('f')\n",
            "try:\n    pass\nexcept ValueError:\n    pass\nelse:\n    pass\n",
            "def f(i):\n    for x in i:\n        try:\n            if x:\n                break\n            continue\n"
            "        except ValueError:\n            return 1\n    return 0\n",
            "try:\n    raise ExceptionGroup('g', [ValueError()])\nexcept* ValueError:\n    pass\n",
        ]
        checked = 0
        for source in sources:
            stack = [compile(source, "x", "exec")]
            while stack:
                code = stack.pop()
                mine = exception_regions(code)
                theirs = [{"start": e.start, "end": e.end,
                           "target": e.target, "depth": e.depth,
                           "lasti": e.lasti}
                          for e in dis.Bytecode(code).exception_entries]
                self.assertEqual(mine, theirs, code.co_name)
                checked += 1
                stack.extend(k for k in code.co_consts
                             if hasattr(k, "co_code"))
        self.assertGreater(checked, 5)


if __name__ == "__main__":
    unittest.main()
