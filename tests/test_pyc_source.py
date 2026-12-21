"""Tests for pyc_source.py (vendored py-cdec wrapper)."""

import ast
import importlib.util
import marshal
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "src"))

from nuitka_decompiler.pyc_source import (  # noqa: E402
    decompile_bytecode_dir,
    decompile_pyc_bytes,
    decompile_pyc_file,
)

KNOWN_SOURCE = (
    'GREETING = "hello"\n'
    "\n"
    "def add_numbers(a, b):\n"
    "    return a + b\n"
    "\n"
    "class Greeter:\n"
    "    def greet(self, name):\n"
    "        return GREETING + name\n"
)


def make_pyc(source=KNOWN_SOURCE, filename="known_module.py"):
    code = compile(source, filename, "exec")
    return importlib.util.MAGIC_NUMBER + b"\x00" * 12 + marshal.dumps(code)


class TestDecompilePycBytes(unittest.TestCase):
    def test_known_source_recovers_names_and_compiles(self):
        result = decompile_pyc_bytes(make_pyc(), name="known_module.py")
        self.assertTrue(result["ok"], result)
        self.assertIsNone(result["error"])
        ast.parse(result["source"])
        compile(result["source"], "known_module.py", "exec")
        for expected in ("add_numbers", "Greeter", "greet", "GREETING"):
            self.assertIn(expected, result["source"])

    def test_bare_marshal_payload(self):
        code = compile(KNOWN_SOURCE, "known_module.py", "exec")
        result = decompile_pyc_bytes(
            marshal.dumps(code), name="known_module.py")
        self.assertTrue(result["ok"], result)
        self.assertTrue(any(
            w.startswith("bare_marshal_payload")
            for w in result["warnings"]))

    def test_corrupt_bytes_named_failure(self):
        result = decompile_pyc_bytes(b"\x00\x01\x02\x03" * 16,
                                     name="broken.py")
        self.assertFalse(result["ok"])
        self.assertTrue(result["error"], result)

    def test_too_small_and_too_large_named(self):
        small = decompile_pyc_bytes(b"tiny", name="tiny.py")
        self.assertFalse(small["ok"])
        self.assertTrue(small["error"].startswith("pyc_too_small"))
        large = decompile_pyc_bytes(
            make_pyc(), name="known_module.py", max_size=16)
        self.assertFalse(large["ok"])
        self.assertTrue(large["error"].startswith("pyc_too_large"))

    def test_missing_autopep8_does_not_break(self):
        # NB: py_cdec.__init__ exports a `main` function that shadows
        # the submodule attribute, so import the module explicitly.
        import importlib

        vendored = importlib.import_module(
            "nuitka_decompiler.vendor.py_cdec.main")

        original = vendored.autopep8
        vendored.autopep8 = None
        try:
            result = decompile_pyc_bytes(
                make_pyc(), name="known_module.py")
        finally:
            vendored.autopep8 = original
        self.assertTrue(result["ok"], result)
        self.assertIn("add_numbers", result["source"])

    def test_file_roundtrip_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "known_module.pyc"
            path.write_bytes(make_pyc())
            result = decompile_pyc_file(path)
            self.assertTrue(result["ok"], result)
            missing = decompile_pyc_file(Path(tmp) / "nope.pyc")
            self.assertFalse(missing["ok"])
            self.assertTrue(
                missing["error"].startswith("pyc_unreadable"))


class TestDecompileBytecodeDir(unittest.TestCase):
    def test_batch_counts_fallback_and_no_collapse(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "bytecode"
            src_dir.mkdir()
            good = src_dir / "known_module.pyc"
            good.write_bytes(make_pyc())
            bad = src_dir / "broken.pyc"
            bad.write_bytes(b"\xff\xfe" * 32)
            items = [
                {"name": "pkg/known_module.py", "path": str(good),
                 "size": good.stat().st_size, "format": "pyc",
                 "errors": []},
                {"name": "broken.py", "path": str(bad),
                 "size": bad.stat().st_size, "format": "pyc",
                 "errors": []},
                {"name": "gone.py", "path": None, "size": 0,
                 "format": "pyc",
                 "errors": ["bytecode_entry_not_bytes: str"]},
            ]
            out_dir = Path(tmp) / "recovered"
            summary = decompile_bytecode_dir(items, out_dir)
            self.assertEqual(summary["extracted"], 3)
            self.assertEqual(summary["converted"], 1)
            self.assertEqual(summary["compiled_ok"], 1)
            self.assertEqual(len(summary["failed"]), 2)
            failed_names = {f["name"] for f in summary["failed"]}
            self.assertEqual(failed_names, {"broken.py", "gone.py"})
            for failure in summary["failed"]:
                self.assertTrue(failure["error"])
            recovered = out_dir / "pkg" / "known_module.py"
            self.assertTrue(recovered.exists())
            compile(recovered.read_text(encoding="utf-8"),
                    str(recovered), "exec")
            # Fallback: the unrecoverable .pyc is kept alongside.
            self.assertTrue((out_dir / "broken.pyc").exists())


if __name__ == "__main__":
    unittest.main()


class TestBatchBudget(unittest.TestCase):
    def test_budget_exceeded_skips_named_and_keeps_pyc(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "mod.pyc"
            src.write_bytes(make_pyc())
            out = Path(tmp) / "out"
            summary = decompile_bytecode_dir(
                [{"name": "mod", "path": str(src)}], out,
                budget_seconds=0.000001)
            self.assertEqual(summary["converted"], 0)
            self.assertIn("decompile_budget_exceeded",
                          summary["failed"][0]["error"])
            self.assertTrue((out / "mod.pyc").exists())

    def test_instruction_cache_returns_copies(self):
        from nuitka_decompiler.vendor.py_cdec.main import (
            get_instructions_for)
        code = compile("x = 1\nprint(x)\n", "t.py", "exec")
        first = get_instructions_for(code)
        first.clear()
        second = get_instructions_for(code)
        self.assertGreater(len(second), 0)
