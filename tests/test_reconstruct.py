"""Tests for reconstruct.py and report.py using generic synthetic inputs."""

import dataclasses
import json
import os
import py_compile
import sys
import tempfile
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "src"))

from nuitka_decompiler.reconstruct import reconstruct_modules  # noqa: E402
from nuitka_decompiler.report import write_reports  # noqa: E402


@dataclasses.dataclass
class CodeRecord:
    name: str
    qualname: str = ""
    filename: str = "app.py"
    line: int = 0
    arg_names: tuple = ()
    flags: int = 0
    kind: str = "function"
    arg_count: int = None
    kw_only_count: int = 0
    pos_only_count: int = 0
    code_kind: str = "normal"
    flag_names: tuple = ()


@dataclasses.dataclass
class UnknownConstant:
    tag: int = 0
    description: str = "unrecognised tag 0x7f"


def sample_sections():
    return [{
        "name": "__main__",
        "constants": [
            "A sample module used for generic reconstruction tests.",
            "json",
            "math",
            "مرحباً بالعالم",
            [1, 2, 3],
            {"name": "sample", "retries": 3, "ratio": 1.5, "enabled": True},
            ("alpha", "beta"),
            {10, 20, 30},
            b"\x01\x02binary",
            None,
            3.5,
            UnknownConstant(),
            CodeRecord("Calculator", "Calculator", line=10, kind="class"),
            "A tiny calculator class.",
            CodeRecord("__init__", "Calculator.__init__", line=13,
                       arg_names=("self", "base"), kind="method"),
            CodeRecord("add", "Calculator.add", line=16,
                       arg_names=("self", "value"), kind="method"),
            CodeRecord("classify", "classify", line=20,
                       arg_names=("number",)),
            "negative",
            "positive",
            CodeRecord("total", "total", line=28, arg_names=("values",)),
            CodeRecord("main", "main", line=35, arg_names=()),
        ],
        "errors": [],
    }]


class ReconstructTests(unittest.TestCase):
    def assertCompiles(self, source, name="mod"):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, name + ".py")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(source)
            py_compile.compile(path, doraise=True)

    def test_basic_module(self):
        result = reconstruct_modules(sample_sections())
        self.assertIn("__main__", result["modules"])
        source = result["modules"]["__main__"]
        stats = result["stats"]["__main__"]
        self.assertCompiles(source)
        self.assertIn("NOT the original source", source)
        self.assertIn("class Calculator:", source)
        self.assertIn("def __init__(self, base):", source)
        self.assertIn("def add(self, value):", source)
        self.assertIn("def classify(number):", source)
        self.assertIn("مرحباً بالعالم", source)
        self.assertIn("_RECOVERED_CONSTANTS", source)
        self.assertIn("body not recovered", source)
        self.assertIn("raise NotImplementedError", source)
        # candidate imports, labelled low confidence
        self.assertIn("import json", source)
        self.assertIn("candidate import (confidence: low)", source)
        self.assertEqual(stats["classes"], 1)
        self.assertEqual(stats["functions"], 5)
        self.assertGreater(stats["constants"], 0)
        self.assertLess(stats["confidence"], 1.0)
        self.assertTrue(any("unknown constant" in u
                            for u in stats["unknowns"]))
        self.assertTrue(any("classify" in u and "body not recovered" in u
                            for u in stats["unknowns"]))

    def test_ordering_by_line(self):
        sections = [{"name": "m", "constants": [
            CodeRecord("second", "second", line=20, arg_names=("x",)),
            CodeRecord("first", "first", line=5, arg_names=("x",)),
        ], "errors": []}]
        source = reconstruct_modules(sections)["modules"]["m"]
        self.assertLess(source.index("def first"), source.index("def second"))
        self.assertCompiles(source)

    def test_hints_body_used_when_parseable(self):
        lifted = {"available": True, "functions": [
            {"name": "total", "events": [],
             "python_hints": ["result = 0",
                              "for value in values:",
                              "    result += value",
                              "return result"]},
            {"name": "classify", "events": [],
             "python_hints": ["this is not python at all !!!"]},
        ]}
        result = reconstruct_modules(sample_sections(), lifted=lifted)
        source = result["modules"]["__main__"]
        self.assertCompiles(source)
        self.assertIn("result += value", source)
        self.assertIn("body reconstructed from lifted hints", source)
        # unparseable hints kept as comments, body still explicit
        self.assertIn("#   this is not python at all !!!", source)

    def test_ambiguous_hints_not_used(self):
        sections = [{"name": "m", "constants": [
            CodeRecord("run", "Alpha.run", line=1, arg_names=("self",),
                       kind="method"),
            CodeRecord("run", "Beta.run", line=5, arg_names=("self",),
                       kind="method"),
        ], "errors": []}]
        lifted = {"available": True, "functions": [
            {"name": "run", "events": [], "python_hints": ["return 1"]},
            {"name": "run", "events": [], "python_hints": ["return 2"]},
        ]}
        result = reconstruct_modules(sections, lifted=lifted)
        source = result["modules"]["m"]
        self.assertCompiles(source)
        self.assertNotIn("return 1", source)
        self.assertIn("class Alpha:", source)  # inferred from qualname
        self.assertIn("class Beta:", source)

    def test_invalid_names_and_duplicates(self):
        sections = [{"name": "m", "constants": [
            CodeRecord("<lambda>", "<lambda>", line=1, arg_names=("x",),
                       kind="lambda"),
            CodeRecord("class", "class", line=2, arg_names=("123bad", "x-y")),
            CodeRecord("dup", "dup", line=3, arg_names=()),
            CodeRecord("dup", "dup", line=4, arg_names=()),
            "string with 'quotes' and \"dquotes\" and \\backslash\nnewline",
            float("inf"), float("nan"), -0.0, 10**40,
        ], "errors": ["blob truncated at offset 9"]}]
        result = reconstruct_modules(sections)
        source = result["modules"]["m"]
        self.assertCompiles(source)
        stats = result["stats"]["m"]
        self.assertTrue(any("blob truncated" in u for u in stats["unknowns"]))
        self.assertTrue(any("duplicate" in u for u in stats["unknowns"]))

    def test_proven_name_value_pairing(self):
        sections = [{"name": "m", "constants": [
            {"name": "LIMIT", "value": 42},
            {"name": "not a name!", "value": 1},
            "loose string",
        ], "errors": []}]
        source = reconstruct_modules(sections)["modules"]["m"]
        self.assertCompiles(source)
        self.assertIn("LIMIT = 42", source)

    def test_empty_and_defensive_inputs(self):
        self.assertEqual(reconstruct_modules([]),
                         {"modules": {}, "stats": {},
                          "skipped_sections": []})
        self.assertEqual(reconstruct_modules(None),
                         {"modules": {}, "stats": {},
                          "skipped_sections": []})
        result = reconstruct_modules(
            [{"name": "empty"}, {"constants": [1, "two"]}, {}],
            native_info={"functions": [{"name": "f"}], "imports": []},
            lifted={"available": False, "functions": []})
        for name, source in result["modules"].items():
            self.assertCompiles(source, name.replace(".", "_"))
        self.assertIn("empty", result["modules"])

    def test_module_record_not_a_function(self):
        sections = [{"name": "m", "constants": [
            CodeRecord("m", "m", line=1, kind="module"),
            "Module docstring candidate sentence here.",
            CodeRecord("f", "f", line=3, arg_names=("a",)),
        ], "errors": []}]
        result = reconstruct_modules(sections)
        source = result["modules"]["m"]
        self.assertCompiles(source)
        self.assertNotIn("def m(", source)
        self.assertIn("Module docstring candidate", source)
        self.assertEqual(result["stats"]["m"]["functions"], 1)

    def test_dict_code_records(self):
        sections = [{"name": "m", "constants": [
            {"name": "f", "qualname": "f", "line": 3,
             "arg_names": ["a"], "kind": "function"},
        ], "errors": []}]
        source = reconstruct_modules(sections)["modules"]["m"]
        self.assertIn("def f(a):", source)
        self.assertCompiles(source)


class ReportTests(unittest.TestCase):
    def test_write_reports(self):
        result = {
            "input": "/tmp/app.bin",
            "format": {"kind": "ELF", "arch": "x86_64", "bits": 64},
            "onefile": {"detected": True, "payload_offset": 12345},
            "constants": {"sections": 2, "total": 40, "unknown": 3},
            "modules": {"__main__": {
                "functions": 5, "classes": 1, "constants": 12,
                "confidence": 0.42,
                "unknowns": ["classify: body not recovered"]}},
            "bytecode_files": ["mod.pyc", {"name": "x.pyc", "size": 10}],
            "unknowns": ["native function 0x401000 not lifted"],
            "errors": [],
            "timings": {"parse": 0.123, "reconstruct": 0.05},
            "version": "0.1.0",
            "raw": b"\x00\x01",
        }
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "nested", "out")
            paths = write_reports(out, result)
            self.assertTrue(os.path.isfile(paths["json"]))
            self.assertTrue(os.path.isfile(paths["md"]))
            with open(paths["json"], encoding="utf-8") as fh:
                payload = json.load(fh)
            self.assertEqual(payload["input"], "/tmp/app.bin")
            self.assertEqual(payload["modules"]["__main__"]["functions"], 5)
            with open(paths["md"], encoding="utf-8") as fh:
                md = fh.read()
            self.assertIn("# Decompilation report", md)
            self.assertIn("__main__", md)
            self.assertIn("classify: body not recovered", md)
            self.assertIn("native function 0x401000 not lifted", md)
            self.assertIn("not** claimed to be complete", md)
            self.assertNotIn("100% recovered", md)

    def test_real_blob_layout(self):
        # Mirrors the measured constants-stream layout of a compiled
        # module: function records first (arg_names = args + locals,
        # arg_count separates them; flags is the blob flag word, not
        # co_flags), then the <module> record, then module-body stores
        # as literal followed by UPPER_SNAKE name.
        sections = [
            {"name": "", "constants": [0, 1, "global"], "errors": []},
            {"name": ".bytecode", "constants": [], "errors": []},
            {"name": "app", "constants": [
                CodeRecord("total", "total", line=5,
                           arg_names=("values", "result", "value"),
                           flags=192, arg_count=1,
                           flag_names=("optimized", "newlocals")),
                "A demo module for layout tests.",
                "app.py",
                CodeRecord("<module>", "<module>", line=1, kind="module"),
                "json",
                "مرحباً بالعالم",
                "GREETING",
                {"retries": 3},
                "CONFIG",
                "A tiny demo class.",
                "Demo",
                CodeRecord("run", "Demo.run", line=9,
                           arg_names=("self",), flags=193, arg_count=1,
                           flag_names=("qualname", "optimized",
                                       "newlocals")),
            ], "errors": []},
        ]
        result = reconstruct_modules(sections)
        self.assertEqual(result["skipped_sections"], ["", ".bytecode"])
        self.assertEqual(sorted(result["modules"]), ["app"])
        source = result["modules"]["app"]
        compile(source, "app.py", "exec")
        self.assertIn("def total(values):", source)
        self.assertIn("recovered local variable names: result, value",
                      source)
        self.assertNotIn("async", source)
        self.assertIn("GREETING = 'مرحباً بالعالم'", source)
        self.assertIn("CONFIG = {'retries': 3}", source)
        self.assertIn("'A demo module for layout tests.'", source)
        self.assertIn("'A tiny demo class.'", source)

    def test_write_reports_defensive(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_reports(tmp, {})
            with open(paths["md"], encoding="utf-8") as fh:
                md = fh.read()
            self.assertIn("Not recorded", md)
            with open(paths["json"], encoding="utf-8") as fh:
                json.load(fh)


if __name__ == "__main__":
    unittest.main()
