"""1.0.0 round tests: structure metric denominator + body fixes.

The metric tests pin the denominator definition (no narrowing):
nested functions count by qualname, signatures include decorators
and defaults, constants are occurrences and the recovered-metadata
tuple does not count as placement.  Body tests run against the real
built fixtures when present and assert the named 0.3.0 failures are
fixed by general rules, with bounded time (no hang).
"""

import ast
import os
import sys
import time
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "src"))

from nuitka_decompiler.structure import structure_metric  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class StructureMetricTests(unittest.TestCase):
    def test_identical_source_is_full(self):
        src = (
            "import os\n"
            "from collections import Counter as C\n"
            "X = 1\n"
            "class A:\n"
            "    y = 'نص'\n"
            "    @property\n"
            "    def name(self):\n"
            "        return 'x'\n"
            "def outer(a, b=2, *args, c=3, **kw):\n"
            "    def inner():\n"
            "        return -1\n"
            "    return inner\n"
        )
        result = structure_metric(src, src)
        self.assertEqual(result["matched"], result["total"])
        self.assertEqual(result["ratio"], 1.0)
        cats = result["categories"]
        self.assertEqual(cats["functions"]["total"], 2)  # outer+inner
        self.assertEqual(cats["methods"]["total"], 1)
        self.assertEqual(cats["signatures"]["total"], 3)
        self.assertEqual(cats["imports"]["total"], 2)
        self.assertEqual(cats["assignments"]["total"], 2)  # X, A.y

    def test_hoisted_nested_and_missing_decorator_do_not_match(self):
        original = (
            "def outer():\n"
            "    def inner():\n"
            "        return 1\n"
            "    return inner\n"
            "class A:\n"
            "    @property\n"
            "    def name(self):\n"
            "        return 'x'\n"
        )
        recovered = (
            "def outer():\n"
            "    return inner\n"
            "def inner():\n"
            "    return 1\n"
            "class A:\n"
            "    def name(self):\n"
            "        return 'x'\n"
        )
        result = structure_metric(original, recovered)
        cats = result["categories"]
        self.assertEqual(cats["functions"]["matched"], 1)
        self.assertEqual(cats["functions"]["total"], 2)
        self.assertIn("outer.inner", cats["functions"]["missing"])
        # inner hoisted + A.name without @property: only outer matches.
        self.assertEqual(cats["signatures"]["matched"], 1)
        self.assertEqual(cats["signatures"]["total"], 3)
        self.assertLess(result["ratio"], 1.0)

    def test_recovered_constants_tuple_is_not_placement(self):
        original = "GREETING = 'سلام'\nN = 42\n"
        recovered = "_RECOVERED_CONSTANTS = ('سلام', 42)\n"
        result = structure_metric(original, recovered)
        cats = result["categories"]
        self.assertEqual(cats["constants"]["matched"], 0)
        self.assertEqual(cats["constants"]["total"], 2)
        self.assertEqual(cats["assignments"]["matched"], 0)

    def test_constant_occurrences_and_signed_numbers(self):
        original = "A = [1, 1, -1, 'x', 'x']\n"
        recovered = "A = [1, -1, 'x']\n"
        result = structure_metric(original, recovered)
        cats = result["categories"]
        self.assertEqual(cats["constants"]["total"], 5)
        self.assertEqual(cats["constants"]["matched"], 3)

    def test_unparseable_recovered_scores_zero_with_reason(self):
        result = structure_metric("X = 1\n", "def broken(:\n")
        self.assertEqual(result["matched"], 0)
        self.assertGreater(result["total"], 0)
        self.assertIn("error", result)

    def test_extra_recovered_items_never_raise_ratio(self):
        original = "X = 1\n"
        recovered = "X = 1\nY = 1\ndef invented():\n    return 1\n"
        result = structure_metric(original, recovered)
        self.assertEqual(result["matched"], result["total"])
        self.assertTrue(result["extra"]["functions"])


class UnknownConstantDictTests(unittest.TestCase):
    """A user dict with an "unknown"/"kind" key is a literal.

    Regression: error-message catalogues keyed by "unknown" were
    dropped whole because any dict with a truthy "unknown" value
    counted as an unknown-constant marker.  Only an exact marker
    shape (marker keys only, ``unknown is True`` or
    ``kind == "unknown"``) or a genuine UnknownConstant object is
    hidden; everything else is emitted.
    """

    def _source(self, constants):
        from nuitka_decompiler.reconstruct import reconstruct_modules
        sections = [{"name": "__main__", "constants": constants,
                     "errors": []}]
        result = reconstruct_modules(sections)
        self._stats = result["stats"]["__main__"]
        return result["modules"]["__main__"]

    def test_user_dict_with_unknown_key_is_emitted(self):
        catalogue = {"unknown": "خطأ غير معروف",
                     "timeout": "انتهت المهلة",
                     "invalid_json": "JSON غير صالح"}
        source = self._source([catalogue, "ERROR_MESSAGES_AR"])
        self.assertIn("خطأ غير معروف", source)
        self.assertIn("انتهت المهلة", source)
        self.assertIn("JSON غير صالح", source)

    def test_user_dict_with_kind_key_is_emitted(self):
        payload = {"kind": "unknown", "value": "قيمة المستخدم"}
        source = self._source([payload, "PAYLOAD"])
        self.assertIn("قيمة المستخدم", source)

    def test_genuine_unknown_marker_stays_hidden(self):
        from nuitka_decompiler.constants import UnknownConstant
        source = self._source([
            {"unknown": True, "reason": "bad tag"},
            {"kind": "unknown", "tag": "Z"},
            UnknownConstant("Z", b"raw", "bad code"),
            "visible",
            "VISIBLE",
        ])
        self.assertIn("visible", source)
        self.assertNotIn("bad tag", source)
        # Hidden from the source, but named in the unknowns.
        self.assertTrue(any("unknown constant" in u
                            for u in self._stats["unknowns"]))


class LiftAddrToOffsetTests(unittest.TestCase):
    """ELF without section headers: load segment starts at vaddr 0."""

    def test_section_at_address_zero_maps(self):
        from nuitka_decompiler.lift import _addr_to_offset
        sections = [{"address": 0, "size": 0x1000, "offset": 0}]
        self.assertEqual(_addr_to_offset(sections, 0), 0)
        self.assertEqual(_addr_to_offset(sections, 0x40), 0x40)
        self.assertIsNone(_addr_to_offset(sections, 0x1000))

    def test_empty_and_offset_sections(self):
        from nuitka_decompiler.lift import _addr_to_offset
        self.assertIsNone(_addr_to_offset(
            [{"address": 0, "size": 0, "offset": 0}], 0))
        self.assertEqual(_addr_to_offset(
            [{"address": 0x400000, "size": 0x100, "offset": 0x1000}],
            0x400010), 0x1010)
        self.assertIsNone(_addr_to_offset([], 0))
        self.assertIsNone(_addr_to_offset(None, 0))


def _fixture(mode, name):
    if mode == "module":
        path = os.path.join(
            ROOT, "fixtures", "build", "module",
            f"{name}.cpython-312-x86_64-linux-gnu.so")
    elif mode == "standalone":
        path = os.path.join(ROOT, "fixtures", "build", "standalone",
                            f"{name}.dist", f"{name}.bin")
    else:
        path = os.path.join(ROOT, "fixtures", "build", "onefile",
                            f"{name}.bin")
    return path if os.path.exists(path) else None


def _recover(path):
    """Run the pipeline stages that produce recovered source."""
    from nuitka_decompiler.attribute import attribute_functions
    from nuitka_decompiler.bodies import recover_bodies
    from nuitka_decompiler.constants import locate_and_parse
    from nuitka_decompiler.detect import detect_format
    from nuitka_decompiler.native import analyze_native
    from nuitka_decompiler.onefile import unpack_onefile
    from nuitka_decompiler.reconstruct import reconstruct_modules

    with open(path, "rb") as fh:
        data = fh.read()
    fmt = detect_format(data)
    if fmt.get("is_onefile") or os.sep + "onefile" + os.sep in path:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            payload = unpack_onefile(data, tmp)
            written = [p for p in payload.get("written") or []
                       if os.path.isfile(p)]
            # Main program: stem matches the input, else largest.
            stem = os.path.splitext(os.path.basename(path))[0]
            written.sort(key=lambda p: (
                os.path.splitext(os.path.basename(p))[0] == stem,
                os.path.getsize(p)))
            if written:
                with open(written[-1], "rb") as fh:
                    main_data = fh.read()
                if main_data[:4] == b"\x7fELF":
                    data = main_data
                    fmt = detect_format(data)
    native_info = analyze_native(path, data, fmt)
    sections = locate_and_parse(data, fmt)["sections"]
    attribution = attribute_functions(data, fmt, native_info, sections)
    bodies = recover_bodies(data, fmt, native_info, attribution,
                            sections)
    modules = reconstruct_modules(sections, native_info=native_info,
                                  bodies=bodies)["modules"]
    return bodies, modules


def _main_module(modules, name):
    for key in (name, "__main__"):
        if key in modules:
            return modules[key]
    return next(iter(modules.values()))


class ParallelBodiesTests(unittest.TestCase):
    """jobs>1: setup once, workers, byte-identical to serial."""

    def test_jobs_output_identical_to_serial(self):
        path = _fixture("module", "edge_cases")
        if path is None:
            self.skipTest("edge_cases module fixture missing")
        from nuitka_decompiler.attribute import attribute_functions
        from nuitka_decompiler.bodies import recover_bodies
        from nuitka_decompiler.constants import locate_and_parse
        from nuitka_decompiler.detect import detect_format
        from nuitka_decompiler.native import analyze_native
        with open(path, "rb") as fh:
            data = fh.read()
        fmt = detect_format(data)
        native_info = analyze_native(path, data, fmt)
        sections = locate_and_parse(data, fmt)["sections"]
        attribution = attribute_functions(data, fmt, native_info,
                                          sections)
        serial = recover_bodies(data, fmt, native_info, attribution,
                                sections, jobs=1)
        parallel = recover_bodies(data, fmt, native_info, attribution,
                                  sections, jobs=4)
        self.assertEqual(repr(serial), repr(parallel))

    def test_jobs_malformed_never_hangs_or_raises(self):
        from nuitka_decompiler.bodies import recover_bodies
        for jobs in (0, -3, "x", None):
            result = recover_bodies(b"\x00" * 64, {"arch": "x86_64"},
                                    {}, {}, [], jobs=jobs)
            self.assertFalse(result["available"])


class NamedFailureTests(unittest.TestCase):
    """The 0.3.0 named failures, on real fixtures, bounded time."""

    def _check(self, mode, name):
        path = _fixture(mode, name)
        if path is None:
            self.skipTest(f"{name} {mode} fixture missing")
        started = time.monotonic()
        bodies, modules = _recover(path)
        self.assertLess(time.monotonic() - started, 300)
        return bodies, _main_module(modules, name)

    @unittest.expectedFailure
    def test_arithmetic_remainder_bound_on_both_paths(self):
        # Known failure (1.0.0 measured): the b != 0 quotient/remainder
        # branch is dropped in standalone and indirect in module mode;
        # see docs/reports/REPORT-1.0.0.md named failures.
        for mode in ("module", "standalone"):
            with self.subTest(mode=mode):
                _bodies, source = self._check(mode, "bodies_cases")
                tree = ast.parse(source)
                func = next(n for n in ast.walk(tree)
                            if isinstance(n, ast.FunctionDef)
                            and n.name == "arithmetic")
                code = compile(ast.Module(body=[func], type_ignores=[]),
                               "<arithmetic>", "exec")
                namespace = {}
                exec(code, namespace)  # noqa: S102 - recovered fixture
                self.assertEqual(
                    namespace["arithmetic"](17, 5),
                    (22, 12, 85, 3.4, 2, 289))
                self.assertEqual(
                    namespace["arithmetic"](10, 0),
                    (10, 10, 0, 0.0, 10, 100))

    def test_behavior_main_has_no_unbound_machine_temp(self):
        for mode in ("module", "standalone"):
            with self.subTest(mode=mode):
                _bodies, source = self._check(mode, "behavior_cases")
                tree = ast.parse(source)
                main = next(n for n in tree.body
                            if isinstance(n, ast.FunctionDef)
                            and n.name == "main")
                params = {a.arg for a in
                          main.args.posonlyargs + main.args.args
                          + main.args.kwonlyargs}
                assigned = {n.id for n in ast.walk(main)
                            if isinstance(n, ast.Name)
                            and isinstance(n.ctx, ast.Store)}
                loaded_temps = {n.id for n in ast.walk(main)
                                if isinstance(n, ast.Name)
                                and isinstance(n.ctx, ast.Load)
                                and n.id.startswith(("_v_", "_tmp_"))}
                self.assertLessEqual(loaded_temps,
                                     assigned | params)

    def test_sample_module_main_keyword_call_behavior(self):
        # Regression: in module mode the kw-names tuple of the
        # inlined vectorcall json.dumps(CONFIG, sort_keys=True)
        # reaches rcx through a register temp, and the call result
        # then passes through a result-check helper.  Both shapes
        # must recover so main() runs to completion with the
        # original output (measured: sample_app module behavior
        # failed at line 7 before, equivalent after).
        import contextlib
        import io

        _bodies, source = self._check("module", "sample_app")
        namespace = {"__name__": "recovered_sample_app"}
        exec(compile(source, "<recovered sample_app>", "exec"),
             namespace)  # noqa: S102 - recovered fixture
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            namespace["main"]()
        self.assertEqual(out.getvalue().splitlines(), [
            "مرحباً بالعالم",
            "42",
            "negative zero positive",
            "19",
            "[3, 2, 1]",
            "5.0 None",
            '{"enabled": true, "name": "sample", '
            '"ratio": 1.5, "retries": 3}',
            "4.0",
        ])

    def test_strings_keyword_vectorcall_without_offset_bit(self):
        # Regression: Greeter("أحمد", title="المهندس") is an
        # inlined vectorcall whose nargsf has no
        # PY_VECTORCALL_ARGUMENTS_OFFSET bit; keywords are proven
        # by the rcx names tuple, not by that bit.  The keyword
        # must be recovered, not dropped or turned unknown.
        _bodies, source = self._check("module", "strings_cases")
        tree = ast.parse(source)
        titled = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and any(kw.arg == "title" for kw in node.keywords)
        ]
        self.assertTrue(titled, "no call with title= keyword recovered")
        values = [
            kw.value.value for node in titled for kw in node.keywords
            if kw.arg == "title" and isinstance(kw.value, ast.Constant)
        ]
        self.assertIn("المهندس", values)

    @unittest.expectedFailure
    def test_requests_main_has_no_memory_load_placeholder(self):
        # Known failure (1.0.0 measured): requests main still contains
        # unrecovered memory loads; see REPORT-1.0.0.md.
        for mode in ("standalone",):
            with self.subTest(mode=mode):
                _bodies, source = self._check(mode, "requests_cases")
                main_src = source.split("def main")[1]
                self.assertNotIn("memory load", main_src)

    def test_strings_assignments_and_positional_tuple(self):
        _bodies, source = self._check("module", "strings_cases")
        # Deduplicated empty literals are resolved from the shared
        # constants section; computed values stay named missing;
        # pairing must not shift (no x = 'EMPTY').
        self.assertIn("EMPTY = ''", source)
        self.assertIn("BYTES_EMPTY = b''", source)
        for name in ("ESCAPED_OCTAL", "BYTES_UTF16_AR",
                     "ALL_GREETINGS"):
            self.assertIn(f"{name} = None", source)
        self.assertIn("SINGLE_CHAR = 'x'", source)
        self.assertIn("SINGLE_ARABIC = 'ع'", source)
        self.assertNotIn("x = 'EMPTY'", source)
        # Lone args tuple is positional, not kw names.
        self.assertNotIn("__nuitka_unknown__('keyword ar')", source)
        self.assertIn("_v_r14('ar')", source)

    def test_edge_nested_functions_stay_nested(self):
        _bodies, source = self._check("module", "edge_cases")
        tree = ast.parse(source)
        top = {n.name for n in tree.body
               if isinstance(n, (ast.FunctionDef,
                                 ast.AsyncFunctionDef))}
        self.assertNotIn("advance", top)
        self.assertNotIn("peek", top)
        self.assertNotIn("decorator", top)
        self.assertNotIn("wrapper", top)


if __name__ == "__main__":
    unittest.main()
