"""Tests for detect / native / lift against the real Nuitka fixture."""

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from nuitka_decompiler.detect import detect_format  # noqa: E402
from nuitka_decompiler.lift import lift_functions  # noqa: E402
from nuitka_decompiler.native import analyze_native  # noqa: E402

FIXTURE = (ROOT / "fixtures" / "build" / "module"
           / "sample_app.cpython-312-x86_64-linux-gnu.so")


@unittest.skipUnless(FIXTURE.exists(), "real fixture not built")
class RealFixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = FIXTURE.read_bytes()
        cls.fmt = detect_format(cls.data, str(FIXTURE))
        cls.native = analyze_native(str(FIXTURE), cls.data, cls.fmt)

    def test_detect_elf_nuitka(self):
        self.assertEqual(self.fmt["format"], "ELF")
        self.assertEqual(self.fmt["arch"], "x86_64")
        self.assertEqual(self.fmt["bits"], 64)
        self.assertEqual(self.fmt["endian"], "little")
        self.assertTrue(self.fmt["is_nuitka"])
        self.assertFalse(self.fmt["is_onefile"])
        self.assertEqual(self.fmt["python_version"], "3.12")
        evidence = "\n".join(self.fmt["nuitka_evidence"])
        self.assertIn("__compiled__", evidence)
        self.assertIn("__nuitka_version__", evidence)

    def test_native_symbols_imports_exports(self):
        self.assertIn("PyInit_sample_app", self.native["exports"])
        for name in ("PyNumber_Add", "PyObject_GetAttrString",
                     "PyModuleDef_Init", "PyList_Append"):
            self.assertIn(name, self.native["imports"])
        self.assertGreater(len(self.native["imports"]), 100)
        pyinit = [s for s in self.native["symbols"]
                  if s["name"] == "PyInit_sample_app"]
        self.assertEqual(len(pyinit), 1)
        self.assertEqual(pyinit[0]["kind"], "function")
        self.assertGreater(pyinit[0]["address"], 0)

    def test_native_sections_and_functions(self):
        names = [s["name"] for s in self.native["sections"]]
        for expected in (".text", ".rodata", ".dynsym", ".eh_frame"):
            self.assertIn(expected, names)
        # Stripped binary: functions must come from .eh_frame + PLT.
        self.assertGreater(len(self.native["functions"]), 100)
        sources = {f["source"] for f in self.native["functions"]}
        self.assertIn("eh_frame", sources)
        self.assertTrue(any(s["value"] == "__compiled__"
                            or "__compiled__" in s["value"]
                            for s in self.native["strings"]))

    def test_lift_events(self):
        # Built-in decoder only: lift is available with no optional
        # native disassembler installed, on every machine.
        result = lift_functions(str(FIXTURE), self.data, self.fmt,
                                self.native)
        self.assertTrue(result["available"], result["reason"])
        self.assertGreater(len(result["functions"]), 100)
        kinds = set()
        call_targets = set()
        hints = []
        for func in result["functions"]:
            for event in func["events"]:
                kinds.add(event["kind"])
                if event["kind"] == "call" and event["target"]:
                    call_targets.add(event["target"])
            hints.extend(func["python_hints"])
        self.assertIn("call", kinds)
        self.assertIn("return", kinds)
        self.assertIn("string_ref", kinds)
        # PLT resolution must surface real CPython API names.
        self.assertIn("PyObject_GetAttrString", call_targets)
        self.assertIn("PyModuleDef_Init", call_targets)
        self.assertTrue(any("candidate" in h for h in hints))
        pyinit = [f for f in result["functions"]
                  if f["name"] == "PyInit_sample_app"]
        self.assertEqual(len(pyinit), 1)
        self.assertTrue(any(e["target"] == "PyModuleDef_Init"
                            for e in pyinit[0]["events"]))


class SyntheticLiftTest(unittest.TestCase):
    """Built-in-decoder lift per architecture, plus explicit limits."""

    @staticmethod
    def _native(code, plt=None, iat=None, strings=None, addr=0x1000):
        return {
            "sections": [{"name": ".text", "address": addr & ~1,
                          "offset": 0, "size": 0x1000}],
            "functions": [{"name": "impl", "address": addr,
                           "size": len(code), "source": "eh_frame"}],
            "plt": plt or {},
            "iat": iat or {},
            "strings": strings or [],
        }

    @staticmethod
    def _events(result):
        assert result["available"], result["reason"]
        return result["functions"][0]["events"]

    def test_lift_x86_64_builtin(self):
        # lea rax, [rip+0xF9] (-> string 0x1100); call PLT; je +2; ret
        code = (bytes.fromhex("488d05f9000000")
                + b"\xe8" + struct.pack("<i", 0x2000 - 0x100C)
                + bytes.fromhex("7402c3"))
        native = self._native(
            code, plt={0x2000: "PyNumber_Add"},
            strings=[{"address": 0x1100, "value": "hello"}])
        result = lift_functions(
            "x", code.ljust(0x100, b"\x90"),
            {"arch": "x86_64", "bits": 64, "endian": "little"}, native)
        events = self._events(result)
        self.assertIn(("call", "PyNumber_Add"),
                      [(e["kind"], e["target"]) for e in events])
        self.assertTrue(any(e["kind"] == "string_ref"
                            and "hello" in e["target"] for e in events))
        self.assertTrue(any(e["kind"] == "branch" for e in events))
        self.assertTrue(any(e["kind"] == "return" for e in events))
        hints = result["functions"][0]["python_hints"]
        self.assertTrue(any("binary '+'" in h for h in hints), hints)

    def test_lift_x86_32_pic_and_iat_builtin(self):
        # call next; pop eax; add eax, 0x1FFB (GOT base 0x3000);
        # lea eax, [eax-0xF00] (-> string 0x2100);
        # call [0x3004] (IAT); ret
        code = (bytes.fromhex("e800000000" "58" "05fb1f0000"
                              "8d8000f1ffff" "ff1504300000" "c3"))
        native = self._native(
            code, iat={0x3004: "PyList_Append"},
            strings=[{"address": 0x2100, "value": "pic-string"}])
        result = lift_functions(
            "x", code.ljust(0x100, b"\x90"),
            {"arch": "x86", "bits": 32, "endian": "little"}, native)
        events = self._events(result)
        self.assertIn(("call", "PyList_Append"),
                      [(e["kind"], e["target"]) for e in events])
        self.assertTrue(any(e["kind"] == "string_ref"
                            and "pic-string" in e["target"]
                            for e in events), events)
        self.assertTrue(any(e["kind"] == "return" for e in events))
        hints = result["functions"][0]["python_hints"]
        self.assertTrue(any("list.append" in h for h in hints), hints)

    def test_lift_arm64_builtin_with_hints(self):
        # bl +0x100 (-> PLT 0x1100); ret
        code = struct.pack("<II", 0x94000040, 0xD65F03C0)
        native = self._native(code, plt={0x1100: "PyNumber_Add"})
        result = lift_functions(
            "x", code.ljust(0x100, b"\x00"),
            {"arch": "arm64", "bits": 64, "endian": "little"}, native)
        events = self._events(result)
        self.assertIn(("call", "PyNumber_Add"),
                      [(e["kind"], e["target"]) for e in events])
        self.assertTrue(any(e["kind"] == "return" for e in events))
        hints = result["functions"][0]["python_hints"]
        self.assertTrue(any("binary '+'" in h for h in hints), hints)

    def test_lift_arm32_thumb_builtin_with_hints(self):
        # push {r4, lr}; bl +0x10 (-> 0x1016); pop {r4, pc}
        code = struct.pack("<HHHH", 0xB510, 0xF000, 0xF808, 0xBD10)
        native = self._native(code, plt={0x1016: "PyList_Append"},
                              addr=0x1001)
        result = lift_functions(
            "x", code.ljust(0x100, b"\x00"),
            {"arch": "arm", "bits": 32, "endian": "little"}, native)
        events = self._events(result)
        self.assertIn(("call", "PyList_Append"),
                      [(e["kind"], e["target"]) for e in events])
        self.assertTrue(any(e["kind"] == "return" for e in events))
        hints = result["functions"][0]["python_hints"]
        self.assertTrue(any("list.append" in h for h in hints), hints)

    def test_lift_limits_are_explicit_without_install_hint(self):
        for fmt, needle in (
                ({"arch": "arm64", "bits": 64, "endian": "big"},
                 "little-endian only"),
                ({"arch": "riscv64", "bits": 64, "endian": "little"},
                 "no built-in disassembly support")):
            result = lift_functions("x", b"\x00" * 64, fmt, {})
            self.assertFalse(result["available"], fmt)
            self.assertIn(needle, result["reason"])
            self.assertNotIn("pip install", result["reason"])
            self.assertEqual(result["functions"], [])


class SyntheticTest(unittest.TestCase):
    def test_unknown_format(self):
        fmt = detect_format(b"not a binary at all", "x.bin")
        self.assertEqual(fmt["format"], "unknown")
        self.assertFalse(fmt["is_nuitka"])
        self.assertIsNone(fmt["python_version"])
        native = analyze_native("x.bin", b"not a binary at all", fmt)
        self.assertEqual(native["functions"], [])

    def test_pyinit_alone_is_not_nuitka(self):
        fmt = detect_format(b"\x7fELF" + b"\x00" * 60 + b"PyInit_demo",
                            "demo.so")
        self.assertFalse(fmt["is_nuitka"])

    def test_onefile_ka_tail(self):
        payload = b"KA\x59" + b"\x00" * 100
        blob = b"\x7fELF" + b"\x00" * 200 + payload \
            + struct.pack("<Q", len(payload))
        fmt = detect_format(blob, "app")
        self.assertTrue(fmt["is_onefile"])
        self.assertTrue(fmt["is_nuitka"])
        self.assertTrue(any("KA" in e for e in fmt["nuitka_evidence"]))

    def test_pe_header_detect(self):
        data = bytearray(0x200)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        data[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", data, 0x84, 0x8664)      # machine x86_64
        struct.pack_into("<H", data, 0x86, 1)           # one section
        struct.pack_into("<H", data, 0x94, 240)         # optional size
        struct.pack_into("<H", data, 0x98, 0x20B)       # PE32+
        fmt = detect_format(bytes(data) + b"__nuitka_version__", "app.exe")
        self.assertEqual(fmt["format"], "PE")
        self.assertEqual(fmt["arch"], "x86_64")
        self.assertEqual(fmt["bits"], 64)
        self.assertTrue(fmt["is_nuitka"])

    def test_macho_header_detect(self):
        data = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6,
                           0, 0, 0, 0)
        fmt = detect_format(data, "app")
        self.assertEqual(fmt["format"], "Mach-O")
        self.assertEqual(fmt["arch"], "arm64")
        self.assertEqual(fmt["bits"], 64)

    def test_truncated_inputs_do_not_crash(self):
        for blob in (b"", b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe",
                     b"\x7fELF\x02\x01" + b"\xff" * 200):
            fmt = detect_format(blob, "x")
            native = analyze_native("x", blob, fmt)
            self.assertIn("functions", native)
            result = lift_functions("x", blob, fmt, native)
            self.assertIn("available", result)


if __name__ == "__main__":
    unittest.main()
