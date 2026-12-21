"""Cross-architecture strings completeness.

Every string literal of the rich ``strings_cases`` fixture (Arabic,
English, mixed, long, bytes) must appear complete in the strings
report *and* in the recovered source for every architecture/format
sample that exists on disk: ELF x86_64/aarch64/arm32/x86-32 (real
Nuitka-generated C cross-compiled) and PE/Mach-O containers carrying
the real constants blob.  Samples are built by
``tools/build_cross_fixtures.py``; missing samples skip, never pass
silently.
"""

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

import measure as M  # noqa: E402

CROSS = ROOT / "fixtures" / "build" / "cross"
SOURCE = ROOT / "fixtures" / "src" / "strings_cases.py"
SAMPLES = {
    "x86_64 ELF": "strings_cases.x86_64.so",
    "aarch64 ELF": "strings_cases.aarch64.so",
    "arm32 ELF": "strings_cases.armv7-android.so",
    "x86-32 ELF": "strings_cases.i686-android.so",
    "PE x86_64": "strings_cases.cp312-win_amd64.pyd",
    "PE x86": "strings_cases.cp312-win32.pyd",
    "PE aarch64": "strings_cases.cp312-win_arm64.pyd",
    "PE arm32": "strings_cases.cp312-win_arm.pyd",
    "Mach-O arm64": "strings_cases.arm64.dylib",
    "Mach-O x86_64": "strings_cases.x86_64.dylib",
}


class ArchStringsTest(unittest.TestCase):
    def test_strings_complete_every_architecture(self):
        literals = M.expected_string_literals(SOURCE)
        self.assertGreater(len(literals), 100)
        checked = 0
        for name, filename in SAMPLES.items():
            sample = CROSS / filename
            if not sample.exists():
                continue
            checked += 1
            with self.subTest(arch=name), \
                    tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "out"
                proc = subprocess.run(
                    [sys.executable, "-m", "nuitka_decompiler",
                     "-i", str(sample), "-o", str(out),
                     "--no-progress"],
                    cwd=ROOT, capture_output=True, text=True,
                    timeout=300,
                    env={"PYTHONPATH": str(ROOT / "src"),
                         "PATH": "/usr/bin:/bin"})
                self.assertEqual(proc.returncode, 0, proc.stderr[-500:])
                rec_py = sorted(out.rglob("*.py"))
                rec_text = "\n".join(
                    p.read_text(encoding="utf-8", errors="replace")
                    for p in rec_py)
                reports = sorted(out.rglob("report.json"))
                layer = M.strings_layer(SOURCE, rec_py, rec_text,
                                        reports, out)
                self.assertEqual(layer["found_in_report"],
                                 layer["expected"],
                                 f"{name} report missing: "
                                 f"{layer.get('missing_in_report')}")
                self.assertEqual(layer["found_in_source"],
                                 layer["expected"],
                                 f"{name} source missing: "
                                 f"{layer.get('missing_in_source')}")
        if not checked:
            self.skipTest("no cross strings samples built; run "
                          "tools/build_cross_fixtures.py")


if __name__ == "__main__":
    unittest.main()
