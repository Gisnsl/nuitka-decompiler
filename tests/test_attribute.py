"""Tests for native-function attribution (attribute.py).

Real-fixture tests are skipUnless the compiled samples exist.
Synthetic tests hand-assemble the few instruction shapes the
attributor recognises (creation sites, loadConstantsBlob pattern,
function tables) for x86-64 SysV, MS x64 and arm64.
"""

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from nuitka_decompiler.attribute import attribute_functions  # noqa: E402
from nuitka_decompiler.constants import (  # noqa: E402
    CodeRecord, locate_and_parse)
from nuitka_decompiler.detect import detect_format  # noqa: E402
from nuitka_decompiler.native import analyze_native  # noqa: E402

MODULE_DIR = ROOT / "fixtures" / "build" / "module"
STANDALONE = (ROOT / "fixtures" / "build" / "standalone"
              / "sample_app.dist" / "sample_app.bin")
SAMPLE_SO = MODULE_DIR / "sample_app.cpython-312-x86_64-linux-gnu.so"
EDGE_SO = MODULE_DIR / "edge_cases.cpython-312-x86_64-linux-gnu.so"


def run_attribution(path):
    data = path.read_bytes()
    fmt = detect_format(data, str(path))
    constants = locate_and_parse(data, fmt)
    native = analyze_native(str(path), data, fmt)
    return attribute_functions(data, fmt, native,
                               constants["sections"]), native


@unittest.skipUnless(SAMPLE_SO.exists(), "real fixture not built")
class SampleModuleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result, cls.native = run_attribution(SAMPLE_SO)
        cls.module = cls.result["modules"]["sample_app"]
        cls.by_qual = {f["qualname"]: f
                       for f in cls.module["functions"]}

    def test_eight_functions_high_confidence_in_text(self):
        self.assertTrue(self.result["available"], self.result["reason"])
        text = next(s for s in self.native["sections"]
                    if s["name"] == ".text")
        expected = ["Calculator.__init__", "Calculator.add",
                    "Calculator.describe", "classify", "total",
                    "countdown", "safe_divide", "main"]
        functions = [f for f in self.module["functions"]
                     if f["kind"] == "function"]
        self.assertEqual([f["qualname"] for f in functions], expected)
        self.assertEqual([f["code_index"] for f in functions],
                         [0, 2, 3, 6, 10, 11, 12, 13])
        for func in functions:
            self.assertEqual(func["confidence"], "high", func)
            self.assertTrue(
                text["address"] <= func["impl_addr"]
                < text["address"] + text["size"], func)
            self.assertEqual(func["impl_offset"], func["impl_addr"])
            self.assertGreater(func["impl_size"], 0)
            self.assertTrue(func["evidence"])

    def test_module_body_attributed(self):
        module = self.by_qual["<module>"]
        self.assertEqual(module["kind"], "module")
        self.assertEqual(module["code_index"], 30)
        self.assertIn(module["confidence"], ("medium", "high"))
        self.assertTrue(any("module code slot 30" in e
                            for e in module["evidence"]))

    def test_mod_consts_and_table_honesty(self):
        self.assertIsNotNone(self.module["mod_consts_addr"])
        self.assertTrue(any("loadConstantsBlob" in e for e in
                            self.module["mod_consts_evidence"]))
        # These builds carry no function_table; that must be a named
        # unknown, not an invented address.
        self.assertIsNone(self.module["function_table_addr"])
        self.assertTrue(any("function_table_not_found" in u
                            for u in self.result["unknowns"]))


@unittest.skipUnless(EDGE_SO.exists(), "real fixture not built")
class EdgeModuleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result, cls.native = run_attribution(EDGE_SO)
        cls.module = cls.result["modules"]["edge_cases"]
        cls.by_qual = {f["qualname"]: f
                       for f in cls.module["functions"]}

    def test_most_records_attributed(self):
        functions = [f for f in self.module["functions"]
                     if f["kind"] == "function"]
        self.assertEqual(len(functions), 22)
        self.assertTrue(all(f["confidence"] == "high"
                            for f in functions))
        # Nested, methods, decorated, async and generator functions.
        for qual in ("traced", "traced.<locals>.decorator",
                     "traced.<locals>.decorator.<locals>.wrapper",
                     "make_counter.<locals>.advance", "fibonacci",
                     "fetch_value", "power", "Shape.__init__",
                     "Rectangle.area", "main"):
            self.assertIn(qual, self.by_qual)

    def test_generator_body_is_context_function(self):
        fib = self.by_qual["fibonacci"]
        self.assertIn("outer_impl_addr", fib)
        self.assertNotEqual(fib["impl_addr"], fib["outer_impl_addr"])

    def test_genexpr_and_module_and_inline_classes(self):
        genexpr = self.by_qual["comprehensions.<locals>.<genexpr>"]
        self.assertEqual(genexpr["kind"], "genexpr")
        module = self.by_qual["<module>"]
        self.assertEqual(module["code_index"], 104)
        unknowns = "\n".join(self.result["unknowns"])
        self.assertIn("inline_class_body", unknowns)
        self.assertIn("Shape", unknowns)
        self.assertIn("Rectangle", unknowns)


@unittest.skipUnless(STANDALONE.exists(), "standalone fixture not built")
class StandaloneTest(unittest.TestCase):
    def test_standalone_main_module(self):
        result, _native = run_attribution(STANDALONE)
        self.assertTrue(result["available"], result["reason"])
        module = result["modules"]["__main__"]
        functions = [f for f in module["functions"]
                     if f["kind"] == "function"]
        self.assertEqual(len(functions), 8)
        self.assertTrue(all(f["confidence"] == "high"
                            for f in functions))
        by_qual = {f["qualname"]: f for f in module["functions"]}
        self.assertEqual(by_qual["<module>"]["code_index"], 30)
        self.assertIsNotNone(module["mod_consts_addr"])


# ------------------------------------------------------------ synthetic

def rip_insn(addr, rex_op_modrm, target):
    rex, op, modrm = rex_op_modrm
    disp = target - (addr + 7)
    return bytes([rex, op, modrm]) + struct.pack("<i", disp)


def mov_load(addr, reg, target):
    rex = 0x48 if reg < 8 else 0x4C
    return rip_insn(addr, (rex, 0x8B, 0x05 | ((reg & 7) << 3)), target)


def lea(addr, reg, target):
    rex = 0x48 if reg < 8 else 0x4C
    return rip_insn(addr, (rex, 0x8D, 0x05 | ((reg & 7) << 3)), target)


def call(addr, target):
    return b"\xe8" + struct.pack("<i", target - (addr + 5))


def code(name, qual, kind="function", code_kind="normal"):
    return CodeRecord(name=name, qualname=qual, kind=kind,
                      code_kind=code_kind)


def synthetic_sections():
    constants = [
        code("foo", "C.foo"),          # 0
        "foo",                          # 1 name
        "C.foo",                        # 2 qualname
        code("<module>", "<module>", kind="module"),  # 3
        "bar",                          # 4 name
        code("bar", "bar"),             # 5
    ]
    return [{"name": "mod", "count": len(constants),
             "constants": constants, "errors": []}]


class SyntheticX86Test(unittest.TestCase):
    """Hand-assembled SysV creation sites + blob pattern + table."""

    def build(self, with_table=True):
        text_addr, rodata_addr = 0x1000, 0x2000
        bss_addr, data_addr = 0x3000, 0x3800
        impl_foo, impl_bar = 0x1100, 0x1140
        callee, loader = 0x1200, 0x1240
        data = bytearray(0x800)
        data[0x400:0x404] = b"mod\x00"
        blob = bytearray()
        addr = text_addr

        def emit(chunk):
            nonlocal addr
            blob.extend(chunk)
            addr += len(chunk)

        # loadConstantsBlob(tstate, &mod_consts, "mod")
        emit(lea(addr, 6, bss_addr))
        emit(lea(addr, 2, rodata_addr))
        emit(call(addr, loader))
        # foo creation site
        emit(mov_load(addr, 6, bss_addr + 8))
        emit(mov_load(addr, 2, bss_addr + 16))
        emit(mov_load(addr, 13, bss_addr))
        emit(lea(addr, 7, impl_foo))
        emit(call(addr, callee))
        # bar creation site (qualname == name)
        emit(mov_load(addr, 6, bss_addr + 32))
        emit(b"\x31\xd2")                       # xor edx, edx
        emit(mov_load(addr, 13, bss_addr + 40))
        emit(lea(addr, 7, impl_bar))
        emit(call(addr, callee))
        # module body loads its code slot
        emit(mov_load(addr, 1, bss_addr + 24))
        emit(b"\xc3")
        data[0:len(blob)] = blob
        # impl bodies load their own code slot twice
        for impl, slot in ((impl_foo, 0), (impl_bar, 40)):
            body = mov_load(impl, 0, bss_addr + slot)
            body += mov_load(impl + 7, 0, bss_addr + slot)
            body += b"\xc3"
            data[impl - text_addr:impl - text_addr + len(body)] = body
        if with_table:
            struct.pack_into("<QQQ", data, 0x700,
                             impl_foo, impl_bar, 0)
        native = {
            "sections": [
                {"name": ".text", "address": text_addr, "size": 0x400,
                 "offset": 0},
                {"name": ".rodata", "address": rodata_addr,
                 "size": 0x100, "offset": 0x400},
                {"name": ".bss", "address": bss_addr, "size": 0x200,
                 "offset": 0x500},
                {"name": ".data", "address": data_addr, "size": 0x100,
                 "offset": 0x700},
            ],
            "functions": [
                {"name": "sub_1000", "address": text_addr,
                 "size": 0x100, "source": "eh_frame"},
                {"name": "sub_1100", "address": impl_foo,
                 "size": 0x40, "source": "eh_frame"},
                {"name": "sub_1140", "address": impl_bar,
                 "size": 0x40, "source": "eh_frame"},
                {"name": "sub_1200", "address": callee,
                 "size": 0x40, "source": "eh_frame"},
                {"name": "sub_1240", "address": loader,
                 "size": 0x40, "source": "eh_frame"},
            ],
            "symbols": [], "plt": {}, "entry": 0, "image_base": 0,
        }
        fmt = {"format": "ELF", "arch": "x86_64", "bits": 64,
               "endian": "little"}
        return bytes(data), fmt, native

    def test_sites_blob_and_table(self):
        data, fmt, native = self.build(with_table=True)
        result = attribute_functions(data, fmt, native,
                                     synthetic_sections())
        self.assertTrue(result["available"], result["reason"])
        module = result["modules"]["mod"]
        self.assertEqual(module["mod_consts_addr"], 0x3000)
        self.assertEqual(module["function_table_addr"], 0x3800)
        by_qual = {f["qualname"]: f for f in module["functions"]}
        self.assertEqual(by_qual["C.foo"]["impl_addr"], 0x1100)
        self.assertEqual(by_qual["C.foo"]["confidence"], "high")
        self.assertEqual(by_qual["bar"]["impl_addr"], 0x1140)
        self.assertEqual(by_qual["bar"]["confidence"], "high")
        self.assertEqual(by_qual["<module>"]["impl_addr"], 0x1000)
        self.assertTrue(any("function_table" in e for e in
                            by_qual["C.foo"]["evidence"]))

    def test_table_only_elimination_is_low(self):
        # No sites / blob pattern: strip the container code, keep
        # only the pointer table and impl bodies without loads.
        data, fmt, native = self.build(with_table=True)
        data = bytearray(data)
        data[0:0x100] = b"\x90" * 0x100
        data[0x100:0x180] = b"\xc3" + b"\x90" * 0x7F
        result = attribute_functions(bytes(data), fmt, native,
                                     synthetic_sections())
        module = result["modules"]["mod"]
        self.assertIsNone(module["mod_consts_addr"])
        self.assertEqual(module["function_table_addr"], 0x3800)
        by_qual = {f["qualname"]: f for f in module["functions"]}
        self.assertEqual(by_qual["C.foo"]["impl_addr"], 0x1100)
        self.assertEqual(by_qual["C.foo"]["confidence"], "low")
        self.assertTrue(any("mod_consts_not_found" in u
                            for u in result["unknowns"]))


class SyntheticPETest(unittest.TestCase):
    def test_ms_x64_site(self):
        base = 0x140000000
        text_addr = base + 0x1000
        rodata_addr = base + 0x2000
        data_addr = base + 0x3000
        impl_foo, callee, loader = text_addr + 0x100, \
            text_addr + 0x200, text_addr + 0x240
        data = bytearray(0x800)
        data[0x400:0x404] = b"mod\x00"
        blob = bytearray()
        addr = text_addr

        def emit(chunk):
            nonlocal addr
            blob.extend(chunk)
            addr += len(chunk)

        # loadConstantsBlob(tstate, &mod_consts, "mod"): rdx, r8
        emit(lea(addr, 2, data_addr))
        emit(lea(addr, 8, rodata_addr))
        emit(call(addr, loader))
        # Function_New(impl, name, qualname, code): rcx, rdx, r8, r9
        emit(mov_load(addr, 2, data_addr + 8))
        emit(mov_load(addr, 8, data_addr + 16))
        emit(mov_load(addr, 9, data_addr))
        emit(lea(addr, 1, impl_foo))
        emit(call(addr, callee))
        emit(mov_load(addr, 1, data_addr + 24))   # module code slot
        emit(b"\xc3")
        data[0:len(blob)] = blob
        body = mov_load(impl_foo, 0, data_addr) * 1
        body += mov_load(impl_foo + 7, 0, data_addr) + b"\xc3"
        off = impl_foo - text_addr
        data[off:off + len(body)] = body
        native = {
            "sections": [
                {"name": ".text", "address": text_addr, "size": 0x400,
                 "offset": 0},
                {"name": ".rdata", "address": rodata_addr,
                 "size": 0x100, "offset": 0x400},
                {"name": ".data", "address": data_addr, "size": 0x200,
                 "offset": 0x500},
            ],
            "functions": [
                {"name": "sub_1", "address": text_addr, "size": 0x100,
                 "source": "pdata"},
                {"name": "sub_2", "address": impl_foo, "size": 0x40,
                 "source": "pdata"},
                {"name": "sub_3", "address": callee, "size": 0x40,
                 "source": "pdata"},
                {"name": "sub_4", "address": loader, "size": 0x40,
                 "source": "pdata"},
            ],
            "symbols": [], "plt": {}, "entry": 0, "image_base": base,
        }
        fmt = {"format": "PE", "arch": "x86_64", "bits": 64,
               "endian": "little"}
        result = attribute_functions(bytes(data), fmt, native,
                                     synthetic_sections())
        module = result["modules"]["mod"]
        self.assertEqual(module["mod_consts_addr"], data_addr)
        by_qual = {f["qualname"]: f for f in module["functions"]}
        self.assertEqual(by_qual["C.foo"]["impl_addr"], impl_foo)
        self.assertEqual(by_qual["C.foo"]["confidence"], "high")
        self.assertIn("<module>", by_qual)


def arm64_adrp(pc, rd, target):
    imm = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    return (0x90000000 | ((imm & 3) << 29)
            | (((imm >> 2) & 0x7FFFF) << 5) | rd)


def arm64_add(rd, rn, imm):
    return 0x91000000 | (imm << 10) | (rn << 5) | rd


def arm64_ldr(rt, rn, offset):
    return 0xF9400000 | ((offset // 8) << 10) | (rn << 5) | rt


def arm64_bl(pc, target):
    return 0x94000000 | (((target - pc) // 4) & 0x3FFFFFF)


class SyntheticArm64Test(unittest.TestCase):
    def test_arm64_site(self):
        text_addr, rodata_addr, bss_addr = 0x1000, 0x2000, 0x3000
        impl_foo, callee, loader = 0x1100, 0x1200, 0x1240
        words = []
        addr = text_addr

        def emit(word):
            nonlocal addr
            words.append(word)
            addr += 4

        # loadConstantsBlob(tstate, &mod_consts, "mod"): x1, x2
        emit(arm64_adrp(addr, 1, bss_addr))
        emit(arm64_add(1, 1, 0))
        emit(arm64_adrp(addr, 2, rodata_addr))
        emit(arm64_add(2, 2, 0))
        emit(arm64_bl(addr, loader))
        # Function_New(impl, name, qualname, code): x0, x1, x2, x3
        emit(arm64_adrp(addr, 9, bss_addr))
        emit(arm64_ldr(1, 9, 8))
        emit(arm64_ldr(2, 9, 16))
        emit(arm64_ldr(3, 9, 0))
        emit(arm64_adrp(addr, 0, impl_foo))
        emit(arm64_add(0, 0, impl_foo & 0xFFF))
        emit(arm64_bl(addr, callee))
        emit(arm64_ldr(10, 9, 24))       # module code slot
        emit(0xD65F03C0)                 # ret
        data = bytearray(0x800)
        data[0x400:0x404] = b"mod\x00"
        struct.pack_into("<%dI" % len(words), data, 0, *words)
        impl_words = [arm64_adrp(impl_foo, 9, bss_addr),
                      arm64_ldr(10, 9, 0), arm64_ldr(10, 9, 0),
                      0xD65F03C0]
        struct.pack_into("<4I", data, impl_foo - text_addr,
                         *impl_words)
        native = {
            "sections": [
                {"name": ".text", "address": text_addr, "size": 0x400,
                 "offset": 0},
                {"name": ".rodata", "address": rodata_addr,
                 "size": 0x100, "offset": 0x400},
                {"name": ".bss", "address": bss_addr, "size": 0x200,
                 "offset": 0x500},
            ],
            "functions": [
                {"name": "sub_1000", "address": text_addr,
                 "size": 0x100, "source": "eh_frame"},
                {"name": "sub_1100", "address": impl_foo,
                 "size": 0x40, "source": "eh_frame"},
                {"name": "sub_1200", "address": callee,
                 "size": 0x40, "source": "eh_frame"},
                {"name": "sub_1240", "address": loader,
                 "size": 0x40, "source": "eh_frame"},
            ],
            "symbols": [], "plt": {}, "entry": 0, "image_base": 0,
        }
        fmt = {"format": "ELF", "arch": "arm64", "bits": 64,
               "endian": "little"}
        result = attribute_functions(bytes(data), fmt, native,
                                     synthetic_sections())
        module = result["modules"]["mod"]
        self.assertEqual(module["mod_consts_addr"], bss_addr)
        by_qual = {f["qualname"]: f for f in module["functions"]}
        self.assertEqual(by_qual["C.foo"]["impl_addr"], impl_foo)
        self.assertEqual(by_qual["C.foo"]["confidence"], "high")
        self.assertIn("<module>", by_qual)


class NoEvidenceTest(unittest.TestCase):
    def test_no_code_records(self):
        result = attribute_functions(
            b"\x7fELF" + b"\x00" * 60,
            {"format": "ELF", "arch": "x86_64", "bits": 64},
            {"sections": [], "functions": [], "symbols": []},
            [{"name": "", "count": 1, "constants": ["x"]}])
        self.assertFalse(result["available"])
        self.assertIn("no_code_records", result["unknowns"])

    def test_unsupported_arch_symbol_only(self):
        native = {
            "sections": [{"name": ".text", "address": 0x1000,
                          "size": 0x400, "offset": 0}],
            "functions": [{"name": "impl_mod$$$function__1_foo",
                           "address": 0x1100, "size": 0x40,
                           "source": "symbol"}],
            "symbols": [{"name": "impl_mod$$$function__1_foo",
                         "address": 0x1100, "size": 0x40,
                         "kind": "function"}],
            "plt": {}, "entry": 0, "image_base": 0,
        }
        fmt = {"format": "ELF", "arch": "riscv64", "bits": 64,
               "endian": "little"}
        sections = [{"name": "mod", "count": 1,
                     "constants": [code("foo", "foo")]}]
        result = attribute_functions(b"\x00" * 0x400, fmt, native,
                                     sections)
        self.assertTrue(any("unsupported_arch" in u
                            for u in result["unknowns"]))
        by_qual = {f["qualname"]: f
                   for f in result["modules"]["mod"]["functions"]}
        self.assertEqual(by_qual["foo"]["impl_addr"], 0x1100)
        self.assertEqual(by_qual["foo"]["confidence"], "medium")


if __name__ == "__main__":
    unittest.main()
