"""CLI and pipeline smoke tests (unittest, standard library only)."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parent.parent / "src")
)

from nuitka_decompiler import __version__  # noqa: E402
from nuitka_decompiler.cli import main  # noqa: E402
from nuitka_decompiler.pipeline import _module_relpath, run_pipeline  # noqa: E402


def _run(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestCli(unittest.TestCase):
    def test_help(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as ctx:
                main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        text = stdout.getvalue()
        self.assertIn("-i", text)
        self.assertIn("--input", text)
        self.assertIn("-o", text)
        self.assertIn("--output", text)

    def test_version(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as ctx:
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(
            stdout.getvalue().strip(), "nuitka-decompiler %s" % __version__
        )
        self.assertEqual(__version__, "1.0.0")

    def test_rejects_python_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "app.py"
            source.write_text("print('hello')\n", encoding="utf-8")
            out = Path(tmp) / "out"
            code, _stdout, stderr = _run(
                ["-i", str(source), "-o", str(out), "--quiet"]
            )
            self.assertNotEqual(code, 0)
            self.assertIn("Python source", stderr)
            # No fake output may be produced for a rejected input.
            self.assertFalse(out.exists())

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            code, _stdout, stderr = _run(
                ["-i", str(Path(tmp) / "nope.bin"), "-o", str(out), "--quiet"]
            )
            self.assertNotEqual(code, 0)
            self.assertIn("does not exist", stderr)
            self.assertFalse(out.exists())

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.bin"
            empty.write_bytes(b"")
            code, _stdout, stderr = _run(
                ["-i", str(empty), "-o", str(Path(tmp) / "out"), "--quiet"]
            )
            self.assertNotEqual(code, 0)
            self.assertIn("empty", stderr)

    def test_pipeline_on_synthetic_binary_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "synthetic.bin"
            # ELF magic plus filler: a small non-Nuitka binary.  The tool
            # must warn and complete generic analysis, not crash or hang.
            binary.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 512)
            out = Path(tmp) / "out"
            code, stdout, _stderr = _run(
                ["-i", str(binary), "-o", str(out), "--quiet",
                 "--stage-timeout", "30"]
            )
            self.assertEqual(code, 0)
            self.assertTrue(out.is_dir())
            self.assertIn("modules:", stdout)
            reports = list(out.glob("report.*"))
            self.assertTrue(reports, "expected at least one report file")

    def test_run_pipeline_result_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "blob.bin"
            binary.write_bytes(b"MZ" + b"\x90" * 256)
            result = run_pipeline(
                str(binary), str(Path(tmp) / "out"),
                quiet=True, stage_timeout=30,
            )
            for key in ("format", "warnings", "errors", "stages",
                        "modules", "module_files", "reports", "stats"):
                self.assertIn(key, result)
            self.assertEqual(
                set(result["stats"]),
                {"modules", "functions", "native_functions",
                 "lifted_functions", "constants", "bytecode",
                 "attributed", "bodies_recovered", "bodies_partial",
                 "bytecode_source_compiled"},
            )

    def test_module_relpath_sanitises_traversal(self):
        self.assertEqual(
            _module_relpath("pkg.sub.mod", 0), Path("pkg/sub/mod.py")
        )
        self.assertEqual(_module_relpath("__main__", 0), Path("__main__.py"))
        evil = _module_relpath("../../etc/passwd", 1)
        self.assertNotIn("..", evil.parts)
        self.assertTrue(str(evil).endswith(".py"))
        self.assertEqual(_module_relpath("", 3), Path("module_3.py"))


if __name__ == "__main__":
    unittest.main()
