"""Optional-library tests: zstandard present, absent, broken.

The core must run with no optional library installed (Termux/Android
may have no zstandard wheel); absence degrades only the onefile
decompression backend, with a clear warning and install hint.
Disassembly is built-in only (x86decode/armdecode): there is no
native-disassembler dependency or extra, lift works with that module
blocked, and that is asserted here so it cannot creep back in.
pyelftools is likewise deliberately not a dependency (measured: no
gain over the built-in ELF parser).
"""

import contextlib
import io
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(
    0, str(Path(__file__).resolve().parent.parent / "src")
)

from nuitka_decompiler import pipeline  # noqa: E402
from nuitka_decompiler.cli import main  # noqa: E402
from nuitka_decompiler.pipeline import detect_libraries, run_pipeline  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = (ROOT / "fixtures" / "build" / "module"
          / "sample_app.cpython-312-x86_64-linux-gnu.so")
# Spelled in pieces so this file itself stays free of the name whose
# absence from the shipped code it asserts.
_REMOVED = "cap" + "stone"


def _missing_libraries():
    return {
        name: {
            "name": name, "available": False, "version": None,
            "extra": extra, "role": "role", "fallback": "fallback",
            "install_hint": ('pip install "nuitka-decompiler[%s]"' % extra
                             if extra else None),
            "error": "ImportError: blocked in test",
        }
        for name, extra in (("zstandard", "onefile"),
                            ("compression.zstd", None))
    }


def _run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), \
            contextlib.redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestDetectLibraries(unittest.TestCase):
    def test_shape_and_hints(self):
        libraries = detect_libraries()
        self.assertEqual(
            set(libraries), {"zstandard", "compression.zstd"})
        info = libraries["zstandard"]
        self.assertEqual(info["extra"], "onefile")
        self.assertIn("[onefile]", info["install_hint"])
        self.assertTrue(info["role"])
        self.assertTrue(info["fallback"])
        if info["available"]:
            self.assertTrue(info["version"])
            self.assertIsNone(info["error"])
        else:
            self.assertTrue(info["error"])

    def test_absent_libraries_reported_not_fatal(self):
        def blocked(name, package=None):
            raise ImportError("No module named %r" % name)

        with mock.patch.object(pipeline.importlib, "import_module",
                               side_effect=blocked):
            libraries = detect_libraries()
        for info in libraries.values():
            self.assertFalse(info["available"])
            self.assertIn("ImportError", info["error"])

    def test_broken_library_reported_not_fatal(self):
        # A half-installed native extension can raise OSError etc.
        def broken(name, package=None):
            raise OSError("cannot load shared object file")

        with mock.patch.object(pipeline.importlib, "import_module",
                               side_effect=broken):
            libraries = detect_libraries()
        for info in libraries.values():
            self.assertFalse(info["available"])
            self.assertIn("OSError", info["error"])

    def test_present_libraries_detected_with_version(self):
        fakes = {}
        for name in ("zstandard", "compression.zstd"):
            module = types.ModuleType(name)
            module.__version__ = "9.9.9-test"
            fakes[name] = module
        with mock.patch.dict(sys.modules, fakes):
            libraries = detect_libraries()
        self.assertTrue(libraries["zstandard"]["available"])
        self.assertTrue(libraries["zstandard"]["version"])
        self.assertTrue(libraries["compression.zstd"]["available"])


class TestPackagingDecision(unittest.TestCase):
    def test_core_has_no_required_dependencies(self):
        try:
            import tomllib
        except ImportError:  # Python < 3.11
            self.skipTest("tomllib unavailable")
        with open(ROOT / "pyproject.toml", "rb") as handle:
            project = tomllib.load(handle)["project"]
        self.assertEqual(project["version"], "1.0.1")
        self.assertEqual(project["dependencies"], [])
        extras = project["optional-dependencies"]
        # No native-disassembler extra; [all] is zstandard only.
        self.assertEqual(set(extras), {"onefile", "all"})
        self.assertTrue(
            any("zstandard" in req for req in extras["onefile"]))
        self.assertEqual(extras["all"], extras["onefile"])
        everything = list(project["dependencies"]) + [
            req for reqs in extras.values() for req in reqs]
        # Removed / measured-no-gain libraries must not reappear.
        self.assertFalse(
            any(_REMOVED in req for req in everything), everything)
        self.assertFalse(
            any("elftools" in req for req in everything), everything)

    def test_shipped_code_has_no_removed_disassembler(self):
        owned = [
            ROOT / "pyproject.toml",
            ROOT / "src" / "nuitka_decompiler" / "lift.py",
            ROOT / "src" / "nuitka_decompiler" / "pipeline.py",
            ROOT / "src" / "nuitka_decompiler" / "cli.py",
            ROOT / "src" / "nuitka_decompiler" / "armdecode.py",
        ]
        for path in owned:
            text = path.read_text(encoding="utf-8").lower()
            self.assertNotIn(_REMOVED, text, str(path))
            self.assertNotIn("[native]", text, str(path))


class TestCliLibraries(unittest.TestCase):
    def test_check_libraries(self):
        code, stdout, _stderr = _run_cli(["--check-libraries"])
        self.assertEqual(code, 0)
        self.assertIn("zstandard", stdout)
        self.assertIn("compression.zstd", stdout)
        self.assertIn("no required dependencies", stdout)
        self.assertNotIn(_REMOVED, stdout.lower())
        self.assertNotIn("[native]", stdout)

    def test_help_mentions_optional_libraries(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as ctx:
                main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        text = stdout.getvalue()
        for needle in ("zstandard", "[onefile]", "[all]",
                       "--check-libraries", "Termux", "built-in"):
            self.assertIn(needle, text)
        self.assertNotIn(_REMOVED, text.lower())
        self.assertNotIn("[native]", text)

    def test_missing_input_still_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main([])
        self.assertEqual(ctx.exception.code, 2)


class TestPipelineWithoutLibraries(unittest.TestCase):
    def _input(self, tmp):
        if SAMPLE.is_file():
            return SAMPLE
        binary = Path(tmp) / "synthetic.bin"
        binary.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 512)
        return binary

    def test_pipeline_runs_and_lift_works_without_optional_libraries(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Block the real imports too -- including the removed
            # native disassembler, proving lift needs none of them
            # even on a machine where they are installed.
            blocked = {_REMOVED: None, "zstandard": None}
            with mock.patch.dict(sys.modules, blocked), \
                    mock.patch.object(pipeline, "detect_libraries",
                                      return_value=_missing_libraries()):
                result = run_pipeline(
                    str(self._input(tmp)), str(Path(tmp) / "out"),
                    quiet=True, stage_timeout=120)
            self.assertEqual(set(result["libraries"]),
                             {"zstandard", "compression.zstd"})
            self.assertFalse(result["libraries"]["zstandard"]["available"])
            self.assertFalse(
                [w for w in result["warnings"]
                 if _REMOVED in w.lower() or "[native]" in w],
                result["warnings"])
            # Degraded, not dead: reports were still written.
            self.assertTrue(result["reports"])
            if SAMPLE.is_file():
                self.assertGreater(result["stats"]["constants"], 0)
                self.assertGreater(result["stats"]["modules"], 0)
                # Lift ran on the built-in decoder alone.
                self.assertTrue(result["lift"]["available"],
                                result["lift"].get("reason"))
                self.assertGreater(len(result["lift"]["functions"]), 100)

    def test_lift_unavailable_warning_states_limit_no_install_hint(self):
        # Unknown-arch synthetic input: lift is unavailable by
        # architecture limit, and the warning must say so plainly
        # instead of telling the user to install anything.
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "synthetic.bin"
            binary.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 512)
            with mock.patch.object(pipeline, "detect_libraries",
                                   return_value=_missing_libraries()):
                result = run_pipeline(
                    str(binary), str(Path(tmp) / "out"),
                    quiet=True, stage_timeout=120)
            lift_warnings = [w for w in result["warnings"]
                             if "lift events unavailable" in w]
            self.assertTrue(lift_warnings, result["warnings"])
            self.assertIn("no built-in disassembly support",
                          lift_warnings[0])
            self.assertNotIn("pip install", lift_warnings[0])
            self.assertNotIn(_REMOVED, lift_warnings[0].lower())
            self.assertTrue(result["reports"])


if __name__ == "__main__":
    unittest.main()
