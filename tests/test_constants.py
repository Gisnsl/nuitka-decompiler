"""Constants blob decoding tests (unittest, standard library only)."""

import math
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from nuitka_decompiler import bytecode as bytecode_mod  # noqa: E402
from nuitka_decompiler import constants as C  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_SO = (
    ROOT
    / "fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so"
)
STANDALONE_BIN = ROOT / "fixtures/build/standalone/sample_app.dist/sample_app.bin"


def varlen(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def section(name, values_bytes, count):
    payload = struct.pack("<H", count) + values_bytes + b"."
    return name.encode() + b"\x00" + struct.pack("<I", len(payload)) + payload


@unittest.skipUnless(
    SAMPLE_SO.exists(),
    "compiled fixture not present (build it with tools/build_fixtures.py)",
)
class TestSampleFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = SAMPLE_SO.read_bytes()
        cls.result = C.locate_and_parse(cls.data, {"format": "ELF", "endian": "little"})

    def test_blob_found_exactly(self):
        self.assertTrue(self.result["found"])
        self.assertEqual(self.result["method"], "bytecode_marker")
        self.assertEqual(self.result["errors"], [])
        names = [s["name"] for s in self.result["sections"]]
        self.assertEqual(names, [".bytecode", "", "sample_app"])
        counts = [s["count"] for s in self.result["sections"]]
        self.assertEqual(counts, [0, 128, 60])
        for sec in self.result["sections"]:
            self.assertEqual(len(sec["constants"]), sec["count"])
            self.assertEqual(sec["errors"], [])

    def test_sample_constants_recovered(self):
        sec = self.result["sections"][2]
        values = sec["constants"]
        self.assertIn("مرحباً بالعالم", values)
        self.assertIn(
            {"name": "sample", "retries": 3, "ratio": 1.5, "enabled": True},
            values,
        )
        self.assertIn([1, 2, 3, 5, 8], values)
        self.assertIn(("alpha", "beta"), values)
        self.assertIn({10, 20, 30}, values)
        self.assertIn(b"\x01\x02binary", values)

    def test_code_records(self):
        sec = self.result["sections"][2]
        records = [v for v in sec["constants"] if isinstance(v, C.CodeRecord)]
        by_qualname = {r.qualname: r for r in records}
        for expected in (
            "Calculator.__init__",
            "Calculator.add",
            "Calculator.describe",
            "classify",
            "total",
            "countdown",
            "safe_divide",
            "main",
            "<module>",
        ):
            self.assertIn(expected, by_qualname)
        add = by_qualname["Calculator.add"]
        self.assertEqual(add.name, "add")
        self.assertEqual(add.line, 20)
        self.assertEqual(add.arg_names, ("self", "value"))
        self.assertEqual(add.arg_count, 2)
        self.assertEqual(add.kind, "function")
        self.assertIsNone(add.filename)  # not stored in the blob format
        self.assertEqual(by_qualname["<module>"].kind, "module")

    def test_find_returns_blob_bytes(self):
        found = C.find_constants_blob(self.data)
        self.assertIsNotNone(found)
        offset, blob, method = found
        self.assertEqual(self.data[offset : offset + len(blob)], blob)
        self.assertTrue(blob.startswith(b".bytecode\x00"))
        sections = C.parse_constants_blob(blob)
        self.assertEqual([s["name"] for s in sections], [".bytecode", "", "sample_app"])


class TestSyntheticValues(unittest.TestCase):
    def parse_values(self, values_bytes, count):
        blob = section("mod", values_bytes, count)
        sections = C.parse_constants_blob(blob)
        self.assertEqual(len(sections), 1)
        self.assertEqual(sections[0]["errors"], [])
        return sections[0]["constants"]

    def test_scalar_tags(self):
        values = b"".join(
            [
                b"n", b"t", b"F",
                b"l" + varlen(300),
                b"q" + varlen(5),
                b"f" + struct.pack("<d", 2.5),
                b"Z\x04",  # +inf
                b"Z\x01",  # -0.0
                b"j" + struct.pack("<dd", 1.5, -2.0),
                b"s", b"wA", b"uhello\x00", b"a__name__\x00",
                b"craw\x00", b"d\x07", b"b" + varlen(3) + b"\x00\x01\x02",
                b"B" + varlen(2) + b"xy",
            ]
        )
        result = self.parse_values(values, 17)
        self.assertEqual(result[0], None)
        self.assertIs(result[1], True)
        self.assertIs(result[2], False)
        self.assertEqual(result[3], 300)
        self.assertEqual(result[4], -5)
        self.assertEqual(result[5], 2.5)
        self.assertEqual(result[6], math.inf)
        self.assertEqual(math.copysign(1, result[7]), -1)
        self.assertEqual(result[8], complex(1.5, -2.0))
        self.assertEqual(result[9:13], ["", "A", "hello", "__name__"])
        self.assertEqual(result[13:16], [b"raw", b"\x07", b"\x00\x01\x02"])
        self.assertEqual(result[16], bytearray(b"xy"))

    def test_containers_and_previous(self):
        # tuple(1, 1 via previous, "x"), dict {a: 1, b: 2} keys-then-values,
        # empty dict, set, frozenset, slice, range
        values = b"".join(
            [
                b"T\x03" + b"l\x01" + b"p" + b"ux\x00",
                b"N\x01" + b"ua\x00" + b"ub\x00" + b"l\x01" + b"l\x02",
                b"U",
                b"S\x02" + b"l\x03" + b"l\x04",
                b"P\x01" + b"l\x05",
                b":" + b"n" + b"l\x0a" + b"n",
                b";" + b"l\x00" + b"l\x05" + b"l\x01",
            ]
        )
        result = self.parse_values(values, 7)
        self.assertEqual(result[0], (1, 1, "x"))
        self.assertEqual(result[1], {"a": 1, "b": 2})
        self.assertEqual(result[2], {})
        self.assertEqual(result[3], {3, 4})
        self.assertEqual(result[4], frozenset({5}))
        self.assertEqual(result[5], slice(None, 10, None))
        self.assertEqual(result[6], range(0, 5, 1))

    def test_large_int_and_builtins(self):
        big = (1 << 70) + 12345
        parts = []
        rest = big
        while rest:
            parts.append(rest & ((1 << 31) - 1))
            rest >>= 31
        encoded = b"g" + varlen(len(parts)) + b"".join(
            varlen(part) for part in reversed(parts)
        )
        values = encoded + b"Oint\x00" + b"EValueError\x00" + b"M\x00" + b"Q\x00" + b"Q\x01"
        result = self.parse_values(values, 6)
        self.assertEqual(result[0], big)
        self.assertIs(result[1], int)
        self.assertIs(result[2], ValueError)
        self.assertIs(result[3], type(None))
        self.assertIs(result[4], Ellipsis)
        self.assertIs(result[5], NotImplemented)

    def test_code_object_variants(self):
        # function with qualname prefix, free vars, kw-only and pos-only
        flags = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0040 | 0x0080 | 0x10
        func = (
            b"C" + varlen(flags)
            + b"uinner\x00"          # name
            + varlen(9)              # line 10
            + b"T\x03" + b"ua\x00" + b"ub\x00" + b"uc\x00"  # var names
            + varlen(2)              # arg count
            + b"uouter\x00"          # qualname prefix
            + b"T\x01" + b"ux\x00"   # free vars
            + varlen(0)              # kw-only = 1
            + varlen(0)              # pos-only = 1
        )
        klass = (
            b"W" + varlen(0x0001)
            + b"uWidget\x00" + varlen(4)
            + b"T\x01" + b"u__module__\x00"
            + b"upkg\x00"
        )
        genexpr = (
            b"Y" + varlen(0x10 | 0x40 | 0x80)
            + varlen(2)
            + b"T\x01" + b"u.0\x00"
        )
        module = b"K" + varlen(0)
        result = self.parse_values(func + klass + genexpr + module, 4)
        record = result[0]
        self.assertEqual(record.qualname, "outer.inner")
        self.assertEqual(record.line, 10)
        self.assertEqual(record.arg_names, ("a", "b", "c"))
        self.assertEqual(record.arg_count, 2)
        self.assertEqual(record.free_vars, ("x",))
        self.assertEqual(record.kw_only_count, 1)
        self.assertEqual(record.pos_only_count, 1)
        self.assertEqual(record.kind, "function")
        self.assertEqual(record.code_kind, "generator")
        self.assertEqual(result[1].kind, "class")
        self.assertEqual(result[1].qualname, "pkg.Widget")
        self.assertEqual(result[2].kind, "genexpr")
        self.assertEqual(result[2].name, "<genexpr>")
        self.assertEqual(result[3].kind, "module")
        self.assertEqual(result[3].line, 1)

    def test_unknown_tag_is_named_error_not_crash(self):
        blob = section("mod", b"l\x01" + b"\x01\x02", 2)
        sections = C.parse_constants_blob(blob)
        self.assertEqual(sections[0]["constants"], [1])
        self.assertTrue(any("unknown_tag" in e for e in sections[0]["errors"]))

    def test_truncated_and_hostile_inputs(self):
        self.assertEqual(C.parse_constants_blob(b""), [])
        self.assertEqual(C.parse_constants_blob(b"\xff" * 64), [])
        # Container claiming far more items than bytes remain.
        blob = section("mod", b"T" + varlen(10**9), 1)
        sections = C.parse_constants_blob(blob)
        self.assertTrue(sections[0]["errors"])
        # Deeply nested tuples hit the depth bound, not the stack.
        nested = b"T\x01" * 500 + b"n"
        blob = section("mod", nested, 1)
        sections = C.parse_constants_blob(blob)
        self.assertTrue(any("too_deep" in e for e in sections[0]["errors"]))
        self.assertIsNone(C.find_constants_blob(b"no blob here" * 100))
        result = C.locate_and_parse(b"")
        self.assertFalse(result["found"])
        self.assertEqual(result["errors"], ["constants_blob_not_found"])

    def test_direct_blob_variant(self):
        payload = struct.pack("<H", 2) + b"l\x2a" + b"uhi\x00" + b"."
        sections = C.parse_constants_blob(payload)
        self.assertEqual(sections[0]["constants"], [42, "hi"])


class TestBytecodeExtraction(unittest.TestCase):
    def test_standalone_bytecode_section(self):
        if not STANDALONE_BIN.exists():
            self.skipTest("standalone fixture not built")
        result = C.locate_and_parse(STANDALONE_BIN.read_bytes())
        self.assertTrue(result["found"])
        bytecode_section = result["sections"][0]
        self.assertEqual(bytecode_section["name"], ".bytecode")
        self.assertGreater(bytecode_section["count"], 100)
        self.assertTrue(
            all(isinstance(v, bytes) for v in bytecode_section["constants"])
        )
        with tempfile.TemporaryDirectory() as tmp:
            entries = bytecode_mod.extract_bytecode(
                result["sections"], tmp, python_version=(3, 12)
            )
            written = [e for e in entries if e["path"]]
            self.assertEqual(len(written), bytecode_section["count"])
            self.assertTrue(all(e["format"] == "pyc" for e in written))
            sample = Path(written[0]["path"]).read_bytes()
            import importlib.util

            self.assertTrue(sample.startswith(importlib.util.MAGIC_NUMBER))
            names = [e["name"] for e in written]
            self.assertIn("__future__.py", names)

    def test_unknown_version_writes_bin(self):
        sections = [
            {
                "name": ".bytecode",
                "constants": [b"\xe3\x00\x00\x00not really marshal"],
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            entries = bytecode_mod.extract_bytecode(sections, tmp)
            self.assertEqual(entries[0]["format"], "marshal-bin")
            self.assertTrue(entries[0]["path"].endswith(".bin"))
            self.assertTrue(entries[0]["errors"])  # honest about the name

    def test_no_bytecode_section(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(bytecode_mod.extract_bytecode([], tmp), [])
            self.assertEqual(
                bytecode_mod.extract_bytecode(
                    [{"name": "mod", "constants": [1]}], tmp
                ),
                [],
            )


if __name__ == "__main__":
    unittest.main()
