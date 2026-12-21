"""Robustness tests: damaged / truncated / random / huge inputs.

Black-box through the public CLI in a subprocess, every run under an
explicit timeout: a hang is a named failure, never a stuck suite.
Contract under test (cli.py docstring): exit 0 = analysis completed
(warnings/errors may be reported), 1 = pipeline failure, 2 = usage
error or rejected input; never a traceback, never a hang, and every
rejection/failure names its reason.
"""

import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
BUILD = ROOT / "fixtures" / "build"

TOOL_TIMEOUT = 180        # seconds per CLI run on small damaged inputs
LARGE_TIMEOUT = 300       # seconds for the large-file case
STAGE_TIMEOUT = "30"


def _run_cli(args, timeout=TOOL_TIMEOUT):
    env = dict(os.environ, PYTHONPATH=str(SRC))
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "nuitka_decompiler"] + args,
            capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        raise AssertionError(
            "CLI hung: exceeded %ss timeout on args %r" % (timeout, args))
    return proc


class _RobustCase(unittest.TestCase):
    def run_on_bytes(self, data, name="input.bin", timeout=TOOL_TIMEOUT,
                     extra=()):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        path.write_bytes(data)
        out = Path(tmp.name) / "out"
        proc = _run_cli(["-i", str(path), "-o", str(out), "--quiet",
                         "--stage-timeout", STAGE_TIMEOUT] + list(extra),
                        timeout=timeout)
        self.assertNotIn("Traceback", proc.stderr,
                         "traceback leaked for %s:\n%s" % (name, proc.stderr))
        self.assertIn(proc.returncode, (0, 1, 2),
                      "unnamed exit code %r for %s" % (proc.returncode, name))
        return proc, out

    def assert_named_rejection(self, proc, out, *needles):
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        for needle in needles:
            self.assertIn(needle, proc.stderr)
        self.assertFalse(out.exists(),
                         "rejected input must not produce fake output")

    def assert_clean_completion(self, proc, out):
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(out.is_dir())
        self.assertTrue((out / "report.json").is_file(),
                        "completed run must leave report.json")
        # A damaged/non-Nuitka input must say so by name, not silently
        # pretend full recovery.
        combined = proc.stdout + proc.stderr
        self.assertTrue(
            "warning:" in combined or "error:" in combined,
            "damaged input completed without any named warning/error:\n"
            + combined)


class TestRejectedInputs(_RobustCase):
    def test_empty_file_rejected_by_name(self):
        proc, out = self.run_on_bytes(b"", "empty.bin")
        self.assert_named_rejection(proc, out, "empty")

    def test_python_source_rejected_by_name(self):
        proc, out = self.run_on_bytes(b"print('hello')\n", "app.py")
        self.assert_named_rejection(proc, out, "Python source")

    def test_missing_file_rejected_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            proc = _run_cli(["-i", str(Path(tmp) / "nope.bin"),
                             "-o", str(out), "--quiet"])
            self.assertNotIn("Traceback", proc.stderr)
            self.assert_named_rejection(proc, out, "does not exist")

    def test_directory_input_rejected_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            proc = _run_cli(["-i", tmp, "-o", str(out), "--quiet"])
            self.assertNotIn("Traceback", proc.stderr)
            self.assert_named_rejection(proc, out, "not a regular file")

    def test_no_arguments_is_usage_error(self):
        proc = _run_cli([])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("-i", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_negative_stage_timeout_is_usage_error(self):
        proc, _out = self.run_on_bytes(b"MZ" + b"\x00" * 64, "x.bin",
                                       extra=())
        self.assertIn(proc.returncode, (0, 1, 2))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.bin"
            path.write_bytes(b"MZ" + b"\x00" * 64)
            proc = _run_cli(["-i", str(path), "-o", str(Path(tmp) / "o"),
                             "--stage-timeout", "-1"])
            self.assertEqual(proc.returncode, 2)
            self.assertIn("--stage-timeout", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_output_path_is_existing_file_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.bin"
            path.write_bytes(b"MZ" + b"\x00" * 256)
            outfile = Path(tmp) / "afile"
            outfile.write_text("occupied", encoding="utf-8")
            proc = _run_cli(["-i", str(path), "-o", str(outfile),
                             "--quiet", "--stage-timeout", STAGE_TIMEOUT])
            self.assertNotIn("Traceback", proc.stderr)
            self.assertIn(proc.returncode, (1, 2))
            self.assertIn("error:", proc.stderr)


class TestDamagedInputs(_RobustCase):
    def test_tiny_elf_magic_only(self):
        proc, out = self.run_on_bytes(b"\x7fELF", "tiny.bin")
        self.assert_clean_completion(proc, out)

    def test_truncated_elf_header(self):
        proc, out = self.run_on_bytes(
            b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 100, "trunc.bin")
        self.assert_clean_completion(proc, out)

    def test_tiny_pe(self):
        proc, out = self.run_on_bytes(b"MZ" + b"\x90" * 64, "tiny.exe")
        self.assert_clean_completion(proc, out)

    def test_random_bytes_seeded(self):
        rng = random.Random(42)
        data = bytes(rng.randrange(256) for _ in range(8192))
        proc, out = self.run_on_bytes(data, "random.bin")
        self.assert_clean_completion(proc, out)

    def test_all_zeros(self):
        proc, out = self.run_on_bytes(b"\x00" * 100000, "zeros.bin")
        self.assert_clean_completion(proc, out)

    def test_all_ones(self):
        proc, out = self.run_on_bytes(b"\xff" * 65536, "ones.bin")
        self.assert_clean_completion(proc, out)

    def test_text_file_with_binary_extension(self):
        proc, out = self.run_on_bytes(
            ("هذا ملف نصي وليس ملفًا مترجمًا\n" * 200).encode("utf-8"),
            "notes.bin")
        self.assert_clean_completion(proc, out)

    def test_pyc_input_does_not_crash(self):
        import py_compile
        with tempfile.TemporaryDirectory() as tmp:
            pyc = Path(tmp) / "mod.pyc"
            py_compile.compile(str(ROOT / "fixtures" / "src" /
                                   "sample_app.py"), cfile=str(pyc))
            data = pyc.read_bytes()
        proc, out = self.run_on_bytes(data, "mod.pyc")
        self.assertIn(proc.returncode, (0, 1, 2))
        if proc.returncode == 0:
            self.assertTrue((out / "report.json").is_file())


@unittest.skipUnless((BUILD / "onefile" / "sample_app.bin").is_file(),
                     "onefile fixture not built")
class TestDamagedRealFixtures(_RobustCase):
    @classmethod
    def setUpClass(cls):
        cls.onefile = (BUILD / "onefile" / "sample_app.bin").read_bytes()
        standalone = (BUILD / "standalone" / "sample_app.dist" /
                      "sample_app.bin")
        cls.standalone = standalone.read_bytes() \
            if standalone.is_file() else None

    def test_truncated_onefile_third(self):
        proc, out = self.run_on_bytes(
            self.onefile[:len(self.onefile) // 3], "trunc-onefile.bin")
        self.assert_clean_completion(proc, out)

    def test_onefile_head_only(self):
        proc, out = self.run_on_bytes(self.onefile[:4096], "head.bin")
        self.assert_clean_completion(proc, out)

    def test_corrupted_onefile_payload(self):
        data = bytearray(self.onefile)
        start = len(data) // 2
        for i in range(start, start + 4096):
            data[i] ^= 0xFF
        proc, out = self.run_on_bytes(bytes(data), "corrupt-onefile.bin")
        self.assert_clean_completion(proc, out)

    def test_truncated_standalone(self):
        if self.standalone is None:
            self.skipTest("standalone fixture not built")
        proc, out = self.run_on_bytes(
            self.standalone[:len(self.standalone) // 4], "trunc-sa.bin")
        self.assert_clean_completion(proc, out)

    def test_corrupted_standalone_middle(self):
        if self.standalone is None:
            self.skipTest("standalone fixture not built")
        data = bytearray(self.standalone)
        start = len(data) // 2
        for i in range(start, start + 8192):
            data[i] ^= 0xFF
        proc, out = self.run_on_bytes(bytes(data), "corrupt-sa.bin")
        self.assertIn(proc.returncode, (0, 1, 2))
        if proc.returncode == 0:
            self.assertTrue((out / "report.json").is_file())


class TestLargeInput(_RobustCase):
    def test_large_sparse_file_no_hang(self):
        # 32 MiB of zeros behind an ELF magic: must finish inside the
        # timeout with a named result, not scan forever.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.bin"
            with path.open("wb") as fh:
                fh.write(b"\x7fELF\x02\x01\x01\x00")
                fh.truncate(32 * 1024 * 1024)
            out = Path(tmp) / "out"
            proc = _run_cli(["-i", str(path), "-o", str(out), "--quiet",
                             "--stage-timeout", STAGE_TIMEOUT],
                            timeout=LARGE_TIMEOUT)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertIn(proc.returncode, (0, 1, 2))
            if proc.returncode == 0:
                self.assertTrue((out / "report.json").is_file())
                combined = proc.stdout + proc.stderr
                self.assertTrue("warning:" in combined
                                or "error:" in combined)


if __name__ == "__main__":
    unittest.main()
