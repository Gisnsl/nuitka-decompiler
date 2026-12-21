"""Corpus / measurement stability tests for the 1.0.0 measurement layers.

These tests pin the denominators of tools/measure.py so they cannot
silently shrink: every fixture source must keep at least its current
constant / string-literal / function / structure-detail counts, the
strings_cases fixture must keep its language/encoding coverage, and
the classification + aggregation helpers must behave on synthetic
inputs with known answers.  A built-fixture test measures
strings_cases (module mode) end to end when the artifact exists.
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "fixtures" / "src"
BUILD = ROOT / "fixtures" / "build"

_spec = importlib.util.spec_from_file_location(
    "nd_measure", ROOT / "tools" / "measure.py")
measure = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(measure)

# Floors measured 2026-12-20 (0.3.0 corpus + strings_cases).  Raising a
# fixture's coverage means raising its floor here; lowering one is a
# denominator shrink and must be justified by name, never silent.
FLOORS = {
    # name: (constants, string_literals, str, bytes, function_defs)
    "sample_app": (22, 17, 16, 1, 8),
    "edge_cases": (43, 40, 40, 0, 22),
    "bodies_cases": (77, 53, 53, 0, 21),
    "behavior_cases": (51, 54, 54, 0, 7),
    "requests_cases": (343, 326, 324, 2, 56),
    "strings_cases": (155, 170, 165, 5, 18),
}
STRUCTURE_FLOORS = {
    # name: {category: floor}
    "strings_cases": {"modules": 1, "classes": 2, "functions": 7,
                      "methods": 11, "signatures": 18, "imports": 5,
                      "assignments": 66},
    "requests_cases": {"modules": 1, "classes": 11, "functions": 10,
                       "methods": 46, "signatures": 56, "imports": 7,
                       "assignments": 44},
}


class TestDenominatorFloors(unittest.TestCase):
    def _literals(self, source):
        """Fixture literals, or skip when this host cannot parse it.

        Some fixture sources use syntax newer than the running host
        (``edge_cases.py`` uses ``match``, 3.10+).  The denominator is
        measured by parsing the source, so on an older host that
        measurement is not possible; the tool itself still has to
        read that host's own bytecode, which the other tests cover.
        """
        try:
            return measure.expected_string_literals(source)
        except SyntaxError as exc:
            raise unittest.SkipTest(
                "%s uses syntax this host (Python %d.%d) cannot "
                "parse: %s" % (source.name, sys.version_info[0],
                               sys.version_info[1], exc.msg))

    def test_default_samples_include_strings_cases(self):
        self.assertIn("strings_cases", measure.DEFAULT_SAMPLES)
        for name in measure.DEFAULT_SAMPLES:
            self.assertTrue((SRC_DIR / (name + ".py")).is_file(),
                            "default sample %s has no source" % name)

    def test_fixture_denominators_do_not_shrink(self):
        for name, floors in FLOORS.items():
            with self.subTest(sample=name):
                source = SRC_DIR / (name + ".py")
                literals = self._literals(source)
                actual = (
                    len(measure.expected_constants(source)),
                    len(literals),
                    sum(1 for lit in literals if lit["kind"] == "str"),
                    sum(1 for lit in literals if lit["kind"] == "bytes"),
                    len(measure.expected_functions(source)),
                )
                for label, got, floor in zip(
                        ("constants", "string_literals", "str", "bytes",
                         "function_defs"), actual, floors):
                    self.assertGreaterEqual(
                        got, floor,
                        "%s %s denominator shrank: %d < floor %d"
                        % (name, label, got, floor))

    def test_structure_detail_denominators_do_not_shrink(self):
        for name, floors in STRUCTURE_FLOORS.items():
            with self.subTest(sample=name):
                detail = measure.expected_structure_detail(
                    SRC_DIR / (name + ".py"), name)
                for category, floor in floors.items():
                    self.assertGreaterEqual(
                        len(detail[category]), floor,
                        "%s %s denominator shrank: %d < floor %d"
                        % (name, category, len(detail[category]), floor))

    def test_denominators_are_deterministic(self):
        for name in FLOORS:
            source = SRC_DIR / (name + ".py")
            first = [(lit["kind"], lit["value"], lit["occurrences"])
                     for lit in self._literals(source)]
            second = [(lit["kind"], lit["value"], lit["occurrences"])
                      for lit in self._literals(source)]
            self.assertEqual(first, second, name)
            self.assertEqual(
                measure.expected_structure_detail(source, name),
                measure.expected_structure_detail(source, name), name)


class TestStringsFixtureCoverage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SRC_DIR / "strings_cases.py"
        cls.literals = measure.expected_string_literals(cls.source)
        cls.values = {lit["value"] for lit in cls.literals
                      if lit["kind"] == "str"}

    def test_script_coverage(self):
        scripts = {lit["script"] for lit in self.literals}
        for script in ("arabic", "latin", "cyrillic", "cjk", "kana",
                       "hangul", "devanagari", "hebrew", "greek",
                       "symbol", "empty", "bytes"):
            self.assertIn(script, scripts)

    def test_encoding_coverage(self):
        encodings = {lit["encoding"] for lit in self.literals}
        for encoding in ("ascii", "bmp-non-ascii", "astral",
                         "bytes-utf8", "bytes-utf16", "bytes-binary",
                         "bytes-empty"):
            self.assertIn(encoding, encodings)

    def test_named_edge_strings_present(self):
        for value in ("", "x", "ع", "مرحباً بالعالم",
                      "هلا والله، حياك الله يا بطل",
                      "Hello, world!", "🚀🔥✨🎉"):
            self.assertIn(value, self.values)
        longest = max(len(v) for v in self.values)
        self.assertGreaterEqual(longest, 1000,
                                "long-string case shrank below 1000 chars")

    def test_fixture_runs_deterministically(self):
        env = dict(os.environ, PYTHONHASHSEED="0", PYTHONIOENCODING="utf-8",
                   PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
        outputs = []
        for _ in range(2):
            proc = subprocess.run(
                [sys.executable, str(self.source)],
                capture_output=True, text=True, timeout=60, env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            outputs.append(proc.stdout)
        self.assertEqual(outputs[0], outputs[1])
        self.assertIn("مرحباً بالعالم", outputs[0])
        self.assertIn("digest:", outputs[0])


class TestClassification(unittest.TestCase):
    def test_script_of(self):
        cases = {
            "": "empty", "hello": "latin", "مرحبا": "arabic",
            "المستخدم Ahmed": "arabic", "Привет": "cyrillic",
            "你好": "cjk", "こんにちは": "kana", "안녕": "hangul",
            "नमस्ते": "devanagari", "שלום": "hebrew", "Γειά": "greek",
            "12345": "symbol", "!@#$": "symbol",
        }
        for value, script in cases.items():
            self.assertEqual(measure.script_of(value), script, repr(value))

    def test_encoding_of(self):
        self.assertEqual(measure.encoding_of("hello"), "ascii")
        self.assertEqual(measure.encoding_of("مرحبا"), "bmp-non-ascii")
        self.assertEqual(measure.encoding_of("🚀"), "astral")
        self.assertEqual(measure.encoding_of("a\x01b"), "control")
        self.assertEqual(measure.encoding_of(b""), "bytes-empty")
        self.assertEqual(measure.encoding_of("مرحبا".encode("utf-8")),
                         "bytes-utf8")
        self.assertEqual(measure.encoding_of(b"H\x00e\x00"), "bytes-utf16")
        self.assertEqual(measure.encoding_of(b"\x00\xff\xfe\xfd"),
                         "bytes-binary")

    def test_synthetic_denominators(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "synth.py"
            source.write_text(
                '"""docstring عربي"""\n'
                "import os\n"
                "from collections import OrderedDict\n"
                "EMPTY = ''\n"
                "GREETING = 'مرحبا'\n"
                "GREETING_AGAIN = 'مرحبا'\n"
                "RAW = b'\\x01\\x02'\n"
                "class Box:\n"
                "    def open(self, key='مفتاح', *rest, **kw):\n"
                "        return f'فتح {key} الآن'\n"
                "def main(argv=None):\n"
                "    return GREETING\n",
                encoding="utf-8")
            literals = measure.expected_string_literals(source)
            by_value = {lit["value"]: lit for lit in literals}
            # Unique denominator: the repeated literal counts once,
            # occurrences remember both.
            self.assertEqual(by_value["مرحبا"]["occurrences"], 2)
            self.assertIn("", by_value)
            self.assertIn(b"\x01\x02", by_value)
            # f-string fragments are literals too.
            self.assertIn("فتح ", by_value)
            self.assertIn(" الآن", by_value)
            detail = measure.expected_structure_detail(source, "synth")
            self.assertEqual(detail["modules"], ["synth"])
            self.assertEqual(detail["classes"], ["Box"])
            self.assertEqual(detail["methods"], ["Box.open"])
            self.assertEqual(detail["functions"], ["main"])
            self.assertIn("Box.open(self, key, *rest, **kw)",
                          detail["signatures"])
            self.assertEqual(detail["imports"], ["collections", "os"])
            for name in ("EMPTY", "GREETING", "GREETING_AGAIN", "RAW"):
                self.assertIn(name, detail["assignments"])


class TestArchDetection(unittest.TestCase):
    def _arch_of(self, data, name="artifact.bin"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_bytes(data)
            return measure.detect_arch(path)

    def test_elf_machines(self):
        def elf(machine):
            head = bytearray(64)
            head[:4] = b"\x7fELF"
            head[4] = 2
            head[5] = 1
            head[18:20] = machine.to_bytes(2, "little")
            return bytes(head)
        self.assertEqual(self._arch_of(elf(62)), "x86_64")
        self.assertEqual(self._arch_of(elf(183)), "aarch64")
        self.assertEqual(self._arch_of(elf(40)), "arm")
        self.assertEqual(self._arch_of(elf(3)), "x86")

    def test_pe_machines(self):
        def pe(machine):
            data = bytearray(512)
            data[:2] = b"MZ"
            data[0x3C:0x40] = (0x80).to_bytes(4, "little")
            data[0x80:0x84] = b"PE\0\0"
            data[0x84:0x86] = machine.to_bytes(2, "little")
            return bytes(data)
        self.assertEqual(self._arch_of(pe(0x8664)), "x86_64")
        self.assertEqual(self._arch_of(pe(0xAA64)), "aarch64")

    def test_macho_and_filename_fallback(self):
        macho = b"\xcf\xfa\xed\xfe" + (0x0100000C).to_bytes(4, "little") \
            + b"\x00" * 24
        self.assertEqual(self._arch_of(macho), "aarch64")
        self.assertEqual(
            self._arch_of(b"junk", "mod.cpython-312-aarch64-linux-gnu.so"),
            "aarch64")
        self.assertIsNone(self._arch_of(b"junk", "mystery.bin"))


class TestSummariseShape(unittest.TestCase):
    def test_summary_rollups_and_json(self):
        def result(name, mode, arch):
            layers = {layer: {"status": "ok"} for layer in measure.LAYERS}
            layers["strings"] = {
                "status": "partial", "expected": 10, "expected_str": 9,
                "expected_bytes": 1, "found_in_source": 8,
                "found_in_report": 10,
                "by_script": {"arabic": {"expected": 4,
                                         "found_in_source": 3,
                                         "found_in_report": 4}},
                "by_encoding": {"ascii": {"expected": 10,
                                          "found_in_source": 8,
                                          "found_in_report": 10}},
            }
            layers["structure_detail"] = {
                "status": "partial", "found": 19, "expected": 20,
                "categories": {"classes": {"found": 1, "expected": 1},
                               "assignments": {"found": 18,
                                               "expected": 19}},
            }
            layers["constants"] = {
                "status": "ok", "found": 5, "expected": 5,
                "by_script": {s: {"found": 1, "expected": 1}
                              for s in ("arabic", "english", "other")},
            }
            layers["bodies"] = {"status": "partial", "recovered": 3,
                                "partial": 1, "not_implemented": 0,
                                "missing": 0, "expected_total": 4}
            layers["behavior"] = {"status": "ok", "scenarios_equal": 1,
                                  "scenarios_total": 1}
            return {"name": name, "mode": mode, "arch": arch,
                    "exists": True, "layers": layers}

        summary = measure.summarise([
            result("a", "module", "x86_64"),
            result("a", "standalone", "aarch64"),
            result("b", "module", "x86_64"),
        ])
        self.assertEqual(summary["strings_totals"]["expected"], 30)
        self.assertEqual(summary["strings_totals"]["found_in_source"], 24)
        self.assertEqual(summary["strings_by_script"]["arabic"]
                         ["found_in_report"], 12)
        self.assertEqual(summary["structure_detail"]["ratio"], 0.95)
        self.assertEqual(summary["by_arch"]["aarch64"]["built"], 1)
        self.assertEqual(summary["by_mode"]["module"]["built"], 2)
        self.assertEqual(summary["by_sample"]["a"]["behavior_equal"], 2)
        json.dumps(summary, ensure_ascii=False)  # must stay JSON-shaped
        for group in (summary["by_sample"], summary["by_mode"],
                      summary["by_arch"]):
            for entry in group.values():
                for key in ("strings_source_ratio", "strings_report_ratio",
                            "structure_ratio"):
                    self.assertTrue(
                        entry[key] is None or 0 <= entry[key] <= 1,
                        "%s out of range: %r" % (key, entry[key]))


def _strings_module_artifact():
    candidates = sorted((BUILD / "module").glob("strings_cases*.so")) + \
        sorted((BUILD / "module").glob("strings_cases*.pyd"))
    return candidates[0] if candidates else None


@unittest.skipUnless(_strings_module_artifact() is not None,
                     "strings_cases module fixture not built "
                     "(tools/build_fixtures.py --source strings_cases)")
class TestStringsCasesMeasured(unittest.TestCase):
    def test_strings_and_structure_measured_end_to_end(self):
        sample = next(s for s in measure.discover_samples(["strings_cases"])
                      if s["mode"] == "module")
        with tempfile.TemporaryDirectory() as tmp:
            result = measure.measure_sample(
                sample, Path(tmp), timeout=600, skip_behavior=True)
        layers = result["layers"]
        self.assertEqual(layers["detection"]["status"], "ok",
                         layers["detection"].get("stderr_tail"))
        strings = layers["strings"]
        self.assertGreaterEqual(strings["expected"], 170)
        # Measured 2026-12-20: source 167/170, report 170/170.
        # Floors leave room for parallel work, never for a collapse.
        self.assertGreaterEqual(strings["source_ratio"], 0.95,
                                strings["missing_in_source"])
        self.assertGreaterEqual(strings["report_ratio"], 0.95,
                                strings["missing_in_report"])
        self.assertGreaterEqual(
            strings["by_script"]["arabic"]["found_in_source"], 50)
        detail = layers["structure_detail"]
        # Measured 2026-12-20: 258/265 = 0.9736.
        self.assertGreaterEqual(detail["ratio"], 0.95,
                                detail["categories"])
        self.assertEqual(detail["categories"]["classes"]["found"],
                         detail["categories"]["classes"]["expected"])
        self.assertEqual(detail["categories"]["signatures"]["found"],
                         detail["categories"]["signatures"]["expected"])
        json.dumps(result, ensure_ascii=False)


if __name__ == "__main__":
    unittest.main()
