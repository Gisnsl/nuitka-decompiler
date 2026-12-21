"""Progress bar and -j/--jobs (core count) tests.

-j means: how many CPU cores / worker processes to use for speed.
All spellings must work, the bar must stay on stderr, and output
files must be byte-identical between -j 1 and -j 4.
"""

import contextlib
import hashlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parent.parent / "src")
)

from nuitka_decompiler import pipeline  # noqa: E402
from nuitka_decompiler.cli import build_parser, main  # noqa: E402
from nuitka_decompiler.pipeline import (  # noqa: E402
    _Progress,
    _jobs_kwargs,
    _merge_bodies_results,
    _merge_lift_results,
    _merge_pyc_results,
    _weighted_chunks,
    resolve_jobs,
    run_pipeline,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = (ROOT / "fixtures" / "build" / "module"
          / "sample_app.cpython-312-x86_64-linux-gnu.so")


def _tree_hash(root):
    digest = hashlib.sha256()
    for path in sorted(Path(root).rglob("*")):
        if path.is_file():
            digest.update(str(path.relative_to(root)).encode())
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
    return digest.hexdigest()


class TestJobsParsing(unittest.TestCase):
    def test_all_spellings(self):
        parser = build_parser()
        for argv in (["-j", "4"], ["--j", "4"], ["-jobs", "4"],
                     ["--jobs", "4"], ["-j4"], ["--jobs=4"],
                     ["-jobs=4"], ["--j=4"]):
            args = parser.parse_args(argv + ["-i", "x.bin"])
            self.assertEqual(args.jobs, 4, argv)

    def test_progress_flags(self):
        parser = build_parser()
        self.assertEqual(
            parser.parse_args(["-i", "x"]).progress_mode, "auto")
        self.assertEqual(
            parser.parse_args(
                ["-i", "x", "--progress"]).progress_mode, "always")
        self.assertEqual(
            parser.parse_args(
                ["-i", "x", "--no-progress"]).progress_mode, "never")
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args(
                    ["-i", "x", "--progress", "--no-progress"])

    def test_help_documents_cores_and_progress(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as ctx:
                main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        text = stdout.getvalue()
        for needle in ("-j <cores>", "--j <cores>", "-jobs <cores>",
                       "--jobs <cores>", "CPU cores", "worker processes",
                       "--progress", "--no-progress", "-j4", "--jobs=4"):
            self.assertIn(needle, text)

    def test_invalid_jobs_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main(["-i", "x.bin", "-j", "0"])
        self.assertEqual(ctx.exception.code, 2)

    def test_resolve_jobs(self):
        self.assertEqual(resolve_jobs(1), 1)
        self.assertEqual(resolve_jobs(4), 4)
        self.assertEqual(resolve_jobs(0), 1)
        self.assertEqual(resolve_jobs(10000), 64)
        self.assertGreaterEqual(resolve_jobs(None), 1)
        self.assertLessEqual(resolve_jobs(None), 4)


class TestProgressBar(unittest.TestCase):
    def test_forced_bar_percent_eta_and_completion(self):
        stream = io.StringIO()  # not a tty: --progress forces the bar
        progress = _Progress(stream=stream, mode="always")
        progress.stage(1, "Detecting format")
        progress.stage_done(1)
        progress.note("a note")
        progress.stage(2, "Checking onefile payload")
        progress.done()
        text = stream.getvalue()
        self.assertIn("━", text)
        self.assertIn("%", text)
        self.assertIn("ETA", text)
        self.assertIn("100%", text)
        self.assertIn("a note", text)
        percents = [int(part.split("%")[0].split()[-1])
                    for part in text.splitlines() if "%" in part]
        self.assertEqual(percents, sorted(percents))  # never goes back
        self.assertEqual(percents[-1], 100)

    def test_auto_non_tty_plain_lines_no_bar(self):
        stream = io.StringIO()
        progress = _Progress(stream=stream, mode="auto")
        progress.stage(1, "Detecting format")
        progress.stage_done(1)
        progress.done()
        text = stream.getvalue()
        self.assertNotIn("━", text)
        self.assertIn("100% Done", text)

    def test_no_progress_plain_and_quiet_silent(self):
        stream = io.StringIO()
        progress = _Progress(stream=stream, mode="never")
        progress.stage(1, "Detecting format")
        progress.done()
        self.assertNotIn("━", stream.getvalue())
        self.assertIn("Detecting format", stream.getvalue())

        stream = io.StringIO()
        progress = _Progress(quiet=True, stream=stream, mode="always")
        progress.stage(1, "Detecting format")
        progress.note("hidden")
        progress.done()
        self.assertEqual(stream.getvalue(), "")

    def test_pipeline_bar_on_stderr_not_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "synthetic.bin"
            binary.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 512)
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = main(["-i", str(binary), "-o", str(Path(tmp) / "out"),
                             "-j", "2", "--progress",
                             "--stage-timeout", "60"])
            self.assertEqual(code, 0)
            self.assertIn("100%", stderr.getvalue())
            self.assertIn("━", stderr.getvalue())
            self.assertNotIn("━", stdout.getvalue())
            self.assertIn("jobs:", stdout.getvalue())
            self.assertIn("2 core(s)", stdout.getvalue())


class TestMergeHelpers(unittest.TestCase):
    def test_weighted_chunks_preserve_order_and_cover(self):
        items = list(range(10))
        weights = [10, 1, 1, 1, 1, 10, 1, 1, 1, 1]
        chunks = _weighted_chunks(items, weights, 3)
        self.assertEqual([i for chunk in chunks for i in chunk], items)
        self.assertLessEqual(len(chunks), 3)

    def test_merge_bodies_unknowns(self):
        shards = [
            {"available": True, "reason": "x",
             "bodies": {("m", "a"): {"lines": []}},
             "unknowns": ["global note", "m:a: first"]},
            {"available": True, "reason": "x",
             "bodies": {("m", "b"): {"lines": []}},
             "unknowns": ["global note", "m:b: second"]},
        ]
        merged = _merge_bodies_results(
            shards, [[("m", "a")], [("m", "b")]])
        self.assertEqual(
            merged["unknowns"],
            ["global note", "m:a: first", "m:b: second"])
        self.assertEqual(list(merged["bodies"]), [("m", "a"), ("m", "b")])
        self.assertEqual(
            merged["reason"], "2 attributed function(s) processed")

    def test_merge_lift_and_pyc(self):
        lifted = _merge_lift_results(
            [{"available": True, "functions": [1]},
             {"available": True, "functions": [2]}], 5000)
        self.assertEqual(lifted["functions"], [1, 2])
        self.assertIn("truncated to 4000 of 5000", lifted["reason"])
        unavailable = _merge_lift_results(
            [{"available": False, "reason": "no native disassembler",
              "functions": []}], 3)
        self.assertFalse(unavailable["available"])

        merged = _merge_pyc_results([
            {"extracted": 2, "converted": 1, "compiled_ok": 1,
             "failed": [{"name": "a"}], "files": [1]},
            {"extracted": 3, "converted": 2, "compiled_ok": 0,
             "failed": [], "files": [2]},
        ])
        self.assertEqual(
            (merged["extracted"], merged["converted"],
             merged["compiled_ok"], len(merged["failed"]),
             merged["files"]),
            (5, 3, 1, 1, [1, 2]))

    def test_jobs_kwargs_only_when_accepted(self):
        def with_jobs(data, jobs=1):
            return jobs

        def without_jobs(data):
            return data

        self.assertEqual(_jobs_kwargs(with_jobs, 4), {"jobs": 4})
        self.assertEqual(_jobs_kwargs(without_jobs, 4), {})


class TestJobsIdenticalOutput(unittest.TestCase):
    def test_j1_vs_j4_byte_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            if SAMPLE.is_file():
                sample = SAMPLE
            else:
                sample = Path(tmp) / "synthetic.bin"
                sample.write_bytes(
                    b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 300000)
            hashes, stats = {}, {}
            for jobs in (1, 4):
                out = Path(tmp) / ("out-j%d" % jobs)
                result = run_pipeline(
                    str(sample), str(out), quiet=True, jobs=jobs,
                    stage_timeout=300)
                # Reports embed the output path; compare trees after
                # normalising that one run-specific string.
                digest = hashlib.sha256()
                for path in sorted(out.rglob("*")):
                    if path.is_file():
                        digest.update(
                            str(path.relative_to(out)).encode())
                        digest.update(path.read_bytes().replace(
                            str(out).encode(), b"<out>"))
                hashes[jobs] = digest.hexdigest()
                stats[jobs] = result["stats"]
            self.assertEqual(hashes[1], hashes[4])
            self.assertEqual(stats[1], stats[4])


if __name__ == "__main__":
    unittest.main()


class TestSubProgress(unittest.TestCase):
    def test_substage_and_elapsed_visible_in_bar(self):
        stream = io.StringIO()
        progress = _Progress(stream=stream, mode="always")
        progress.stage(5, "Decompiling bytecode to source (py-cdec)")
        progress.substage(5, 3, 24)
        progress.tick()
        text = stream.getvalue()
        self.assertIn("(3/24)", text)
        self.assertIn("elapsed", text)

    def test_substage_plain_lines_without_bar(self):
        stream = io.StringIO()
        progress = _Progress(stream=stream, mode="never")
        progress.stage(5, "Decompiling bytecode to source (py-cdec)")
        progress.substage(5, 1, 4)
        self.assertIn("1/4 parts done", stream.getvalue())
