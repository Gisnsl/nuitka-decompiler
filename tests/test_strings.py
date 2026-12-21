"""Complete-strings tests: blob inventory, native extraction, report.

Standard library only.  Fixture-binary tests skip when the built
fixtures are absent (they are not shipped in every package).
"""

import json
import os
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from nuitka_decompiler import constants as C  # noqa: E402
from nuitka_decompiler import strings as S  # noqa: E402
from nuitka_decompiler.report import write_reports  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REQUESTS_SO = (ROOT / "fixtures/build/module"
               / "requests_cases.cpython-312-x86_64-linux-gnu.so")
SAMPLE_SO = (ROOT / "fixtures/build/module"
             / "sample_app.cpython-312-x86_64-linux-gnu.so")


def sections_with(constants, name="mod"):
    return [{"name": name, "constants": constants, "errors": []}]


class BlobInventoryTests(unittest.TestCase):
    def test_dict_keys_and_values_whatever_the_key_names(self):
        # Regression shape: a dict whose keys include "unknown" must
        # still have every key and value inventoried.
        sections = sections_with([
            {"unauthorized": "بيانات الاعتماد غير صحيحة",
             "unknown": "خطأ غير معروف، راجع السجلات",
             "invalid_json": "استجابة الخادم ليست JSON صالحاً"},
            {"unknown": "Unknown error, check the logs"},
        ])
        occ = C.iter_constant_strings(sections)
        values = [o["value"] for o in occ]
        for expected in ("unauthorized", "unknown", "invalid_json",
                         "بيانات الاعتماد غير صحيحة",
                         "خطأ غير معروف، راجع السجلات",
                         "استجابة الخادم ليست JSON صالحاً",
                         "Unknown error, check the logs"):
            self.assertIn(expected, values)
        roles = {o["value"]: o["role"] for o in occ}
        self.assertEqual(roles["invalid_json"], "dict_key")
        self.assertEqual(roles["Unknown error, check the logs"],
                         "dict_value")

    def test_nested_containers_bytes_and_docstring_shaped(self):
        sections = sections_with([
            "وحدة تجريبية للاختبار / Demo module docstring.",
            ["قائمة", ("داخلي", {"مفتاح": "قيمة متداخلة"})],
            b"\x00\x01fixture-marker\xff",
            bytearray(b"bytearray-value"),
            {"nested": {"deep": ["أعمق قيمة"]}},
            {frozenset({"عنصر مجموعة"})},
        ])
        occ = C.iter_constant_strings(sections)
        str_values = [o["value"] for o in occ if o["kind"] == "str"]
        bytes_values = [o["value"] for o in occ if o["kind"] == "bytes"]
        for expected in ("وحدة تجريبية للاختبار / Demo module docstring.",
                         "قائمة", "داخلي", "مفتاح", "قيمة متداخلة",
                         "أعمق قيمة", "عنصر مجموعة"):
            self.assertIn(expected, str_values)
        self.assertIn(b"\x00\x01fixture-marker\xff", bytes_values)
        self.assertIn(b"bytearray-value", bytes_values)

    def test_code_record_names_args_and_free_vars(self):
        record = C.CodeRecord(
            name="حساب", qualname="Calculator.حساب",
            arg_names=("self", "قيمة", "نتيجة"), free_vars=("خارجي",),
            kind="function", arg_count=2)
        occ = C.iter_constant_strings(sections_with([record]))
        by_role = {}
        for o in occ:
            by_role.setdefault(o["role"], []).append(o["value"])
        self.assertEqual(by_role["code_name"], ["حساب"])
        self.assertEqual(by_role["code_qualname"], ["Calculator.حساب"])
        self.assertEqual(by_role["arg_name"], ["self", "قيمة", "نتيجة"])
        self.assertEqual(by_role["free_var"], ["خارجي"])

    def test_unknown_constant_raw_is_named_not_dropped(self):
        sections = sections_with([
            C.UnknownConstant("Z", b"raw-payload", "bad code")])
        occ = C.iter_constant_strings(sections)
        self.assertEqual(len(occ), 1)
        self.assertEqual(occ[0]["role"], "unknown_raw")
        self.assertEqual(occ[0]["value"], b"raw-payload")

    def test_empty_and_malformed_sections(self):
        self.assertEqual(C.iter_constant_strings([]), [])
        self.assertEqual(C.iter_constant_strings(None), [])
        self.assertEqual(C.iter_constant_strings([{"name": "x"}]), [])
        self.assertEqual(C.iter_constant_strings(["junk", 42]), [])

    def test_self_referential_container_does_not_hang(self):
        loop = ["بداية"]
        loop.append(loop)
        start = time.monotonic()
        occ = C.iter_constant_strings(sections_with([loop]))
        self.assertLess(time.monotonic() - start, 5)
        self.assertIn("بداية", [o["value"] for o in occ])


class NativeExtractionTests(unittest.TestCase):
    def _planted(self):
        planted = [
            ("مرحبا بالعالم هذا نص عربي كامل", "utf-8"),
            ("Hello native world string", "utf-8"),
            ("نص عربي بترميز ستة عشر بت", "utf-16le"),
            ("Wide English text here", "utf-16le"),
            ("نص عريض بترتيب بايتات معكوس", "utf-16be"),
            ("Big endian wide text", "utf-16be"),
            ("مختلط Mixed text 123", "utf-16le"),
        ]
        rng = random.Random(42)
        buf = bytearray(rng.randbytes(200_000))
        offset = 1000
        for text, encoding in planted:
            raw = (b"\x00\x00" + text.encode(encoding)
                   + (b"\x00\x00" if "16" in encoding else b"\x00"))
            buf[offset:offset + len(raw)] = raw
            offset += len(raw) + 5000
        return bytes(buf), planted

    def test_planted_all_encodings_recovered_exactly(self):
        data, planted = self._planted()
        result = S.extract_native_strings(data)
        found = {(e["value"], e["encoding"]) for e in result["strings"]}
        for text, encoding in planted:
            self.assertIn((text, encoding), found)

    def test_noise_is_bounded_and_measured(self):
        # Pure random bytes, whole-file fallback scope: the filter must
        # keep noise far below the naive printable-run count.  The
        # bound is loose (measured ~900) so the test is stable, but a
        # filter regression to thousands fails it.
        data, planted = self._planted()
        result = S.extract_native_strings(data)
        noise = [e for e in result["strings"]
                 if all(text not in e["value"] for text, _ in planted)]
        self.assertLess(len(noise), 1500)
        self.assertEqual(result["parameters"]["scan_scope"],
                         "whole file (no section table recognised)")

    def test_utf16_alignment_not_double_counted(self):
        text = "Alignment check string"
        data = b"\x00\x00" + text.encode("utf-16le") + b"\x00\x00"
        result = S.extract_native_strings(data)
        matches = [e for e in result["strings"] if e["value"] == text]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["encoding"], "utf-16le")

    def test_short_and_symbol_only_strings_filtered(self):
        data = b"\x00ab\x00!!!!####\x00ok\x00valid string here\x00"
        values = [e["value"] for e in S.extract_native_strings(data)
                  ["strings"]]
        self.assertIn("valid string here", values)
        self.assertNotIn("ab", values)
        self.assertNotIn("!!!!####", values)

    def test_corrupt_and_empty_input_no_hang(self):
        for data in (b"", b"\x00" * 1000, b"\xff" * 1000,
                     bytes(range(256)) * 40):
            start = time.monotonic()
            result = S.extract_native_strings(data)
            self.assertLess(time.monotonic() - start, 5)
            self.assertIn("strings", result)

    def test_cap_is_named(self):
        data = b"\x00".join(b"string number %d here" % i
                             for i in range(500))
        result = S.extract_native_strings(data, max_strings=10)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["strings"]), 10)


class StringsReportTests(unittest.TestCase):
    def test_coverage_two_numbers_separate(self):
        sections = sections_with([
            "هذا نص عادي من الخادم\nSecond line\nسطر ثالث",
            {"unknown": "خطأ غير معروف", "key": "قيمة القاموس"},
            "Missing English string",
            b"raw-bytes-value",
        ])
        # Recovered source carries the first string only in escaped
        # (repr) form, the dict values verbatim, and not the English
        # string at all.
        source = ("PLAIN = 'هذا نص عادي من الخادم\\nSecond line\\n"
                  "سطر ثالث'\n"
                  "X = 'خطأ غير معروف'\nY = 'قيمة القاموس'\n")
        report = S.build_strings_report(sections=sections,
                                        recovered_texts=[source])
        blob = report["blob"]
        self.assertEqual(blob["in_strings_report"]["found"],
                         blob["in_strings_report"]["total"])
        coverage = blob["in_recovered_source"]
        self.assertEqual(coverage["total"],
                         blob["unique_str_len_ge_2"])
        self.assertIn("Missing English string", coverage["missing"])
        self.assertNotIn("خطأ غير معروف", coverage["missing"])
        self.assertEqual(
            coverage["by_script"]["arabic"]["found"],
            coverage["by_script"]["arabic"]["total"])
        self.assertEqual(blob["unique_bytes"], 1)
        self.assertEqual(blob["bytes_strings"][0]["utf8"],
                         "raw-bytes-value")

    def test_no_recovered_source_is_unavailable_not_zero(self):
        report = S.build_strings_report(
            sections=sections_with(["نص ما هنا"]))
        self.assertIsNone(report["blob"]["in_recovered_source"])

    def test_surrogate_string_is_escaped_not_crashing(self):
        sections = sections_with(["bad\ud800surrogate text"])
        report = S.build_strings_report(sections=sections,
                                        recovered_texts=[""])
        entry = report["blob"]["strings"][0]
        self.assertTrue(entry["escaped"])
        json.dumps(report, ensure_ascii=False)  # must not raise

    def test_write_strings_report_files(self):
        report = S.build_strings_report(
            data=b"\x00hello native string\x00",
            sections=sections_with(["مرحبا بالعالم", "hello blob"]),
            recovered_texts=["x = 'مرحبا بالعالم'\n"])
        with tempfile.TemporaryDirectory() as tmp:
            paths = S.write_strings_report(tmp, report)
            with open(paths["strings_json"], encoding="utf-8") as fh:
                payload = json.load(fh)
            self.assertIn("denominator", payload)
            md = Path(paths["strings_md"]).read_text(encoding="utf-8")
            self.assertIn("مرحبا بالعالم", md)
            self.assertIn("in recovered source", md)
            self.assertIn("in this strings report", md)

    def test_classify_script(self):
        self.assertEqual(S.classify_script("مرحبا hello"), "arabic")
        self.assertEqual(S.classify_script("hello"), "english")
        self.assertEqual(S.classify_script("12345 !!!"), "other")


class ReportIntegrationTests(unittest.TestCase):
    def test_write_reports_emits_strings_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            out.mkdir()
            (out / "mod.py").write_text(
                "GREETING = 'مرحبا بالعالم'\n", encoding="utf-8")
            binary = Path(tmp) / "app.bin"
            binary.write_bytes(b"\x00hello native string\x00")
            paths = write_reports(str(out), {"input": str(binary)})
            self.assertTrue(os.path.isfile(paths["strings_json"]))
            self.assertTrue(os.path.isfile(paths["strings_md"]))
            payload = json.loads(
                Path(paths["json"]).read_text(encoding="utf-8"))
            self.assertEqual(payload["strings_summary"]["status"], "ok")
            md = Path(paths["md"]).read_text(encoding="utf-8")
            self.assertIn("## Strings", md)
            self.assertIn("strings.json", md)

    def test_write_reports_defensive_without_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_reports(tmp, {})
            payload = json.loads(
                Path(paths["json"]).read_text(encoding="utf-8"))
            self.assertIn("strings_summary", payload)


@unittest.skipUnless(REQUESTS_SO.is_file(), "requests fixture not built")
class RealFixtureTests(unittest.TestCase):
    def test_requests_blob_strings_complete_in_report(self):
        data = REQUESTS_SO.read_bytes()
        report = S.build_strings_report(data=data)
        blob = report["blob"]
        self.assertTrue(report["blob_found"])
        self.assertEqual(blob["in_strings_report"]["found"],
                         blob["in_strings_report"]["total"])
        values = {e["value"] for e in blob["strings"]}
        # The strings missing from recovered source in 0.3.0 are all
        # in the blob and therefore in this inventory.
        for expected in ("invalid_json",
                         "بيانات الاعتماد غير صحيحة أو منتهية",
                         "خطأ غير معروف، راجع السجلات",
                         "Credentials are invalid or expired",
                         "Unknown error, check the logs",
                         "هذا نص عادي من الخادم\nSecond line in English"
                         "\nسطر ثالث بالعربية"):
            self.assertIn(expected, values)
        self.assertEqual(blob["by_script"]["arabic"], 77)
        native = report["native"]
        self.assertEqual(native["parameters"]["scan_scope"],
                         "elf non-executable sections")
        self.assertGreater(native["by_script"].get("arabic", 0), 0)

    @unittest.skipUnless(SAMPLE_SO.is_file(), "sample fixture missing")
    def test_sample_app_native_scope_and_scripts(self):
        report = S.build_strings_report(data=SAMPLE_SO.read_bytes())
        self.assertTrue(report["blob_found"])
        self.assertGreater(report["blob"]["unique_str"], 0)
        self.assertGreater(report["native"]["unique"], 0)


if __name__ == "__main__":
    unittest.main()
