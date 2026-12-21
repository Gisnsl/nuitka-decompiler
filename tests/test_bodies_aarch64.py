"""aarch64 body-recovery tests (backend IR + real cross fixture)."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from nuitka_decompiler.attribute import attribute_functions  # noqa: E402
from nuitka_decompiler.bodies import recover_bodies  # noqa: E402
from nuitka_decompiler.constants import locate_and_parse  # noqa: E402
from nuitka_decompiler.detect import detect_format  # noqa: E402
from nuitka_decompiler.native import analyze_native  # noqa: E402

CROSS = os.path.join(os.path.dirname(__file__), "..", "fixtures",
                     "build", "cross")


def load_bodies(name):
    path = os.path.join(CROSS, name)
    if not os.path.exists(path):
        raise unittest.SkipTest("cross fixture not built: %s" % name)
    with open(path, "rb") as fh:
        data = fh.read()
    fmt = detect_format(data, path)
    native = analyze_native(path, data, fmt)
    consts = locate_and_parse(data, fmt)
    attr = attribute_functions(data, fmt, native,
                               consts.get("sections") or [])
    bodies = recover_bodies(data, fmt, native, attr, consts, jobs=1)
    return fmt, native, consts, attr, bodies

from nuitka_decompiler.body_aarch64 import decode_aarch64_ir  # noqa: E402
from nuitka_decompiler.body_ir import ir_kind, profile_for_arch  # noqa: E402


class AArch64IRTest(unittest.TestCase):
    def test_profile_and_kinds(self):
        profile = profile_for_arch("arm64")
        self.assertEqual(profile.arch, "aarch64")
        self.assertEqual(profile.ret_reg, "rdi")  # x0
        self.assertEqual(profile.arg_regs[2], "rdx")  # x2 = pars
        self.assertIsNone(profile_for_arch("riscv64"))

    def test_adrp_add_const_and_bl_blr_ret(self):
        code = struct.pack(
            "<IIIIIIII",
            0xD10143FF,  # sub sp, sp, #0x50
            0xAA0003F3,  # mov x19, x0
            0xF0000755,  # adrp x21, page
            0x910162B5,  # add x21, x21, #0x58
            0xF94002A2,  # ldr x2, [x21]
            0x94000040,  # bl +0x100
            0xD63F0100,  # blr x8
            0xD65F03C0,  # ret
        )
        insns = decode_aarch64_ir(code, 0x9F50)
        kinds = [ir_kind(i) for i in insns]
        self.assertIn("call", kinds)
        self.assertIn("return", kinds)
        # adrp+add materialises a proven absolute address, and the
        # load through it is a const_load (rip_target slot).
        loads = [i for i in insns if ir_kind(i) == "const_load"]
        self.assertTrue(loads)
        self.assertIsNotNone(
            loads[0].operands[1].get("rip_target"))
        self.assertFalse(any(i.unknown for i in insns))

    def test_movz_movk_cbz_csel(self):
        code = struct.pack(
            "<IIIII",
            0xD2800540,  # movz x0, #42
            0xF2A24680,  # movk x0, #0x1234, lsl #16
            0xB4000040,  # cbz x0, +8
            0x9A820020,  # csel x0, x1, x2, eq
            0xD65F03C0,  # ret
        )
        insns = decode_aarch64_ir(code, 0x1000)
        self.assertFalse(any(i.unknown for i in insns))
        self.assertEqual(insns[0].operands[1]["value"], 42)
        self.assertEqual(insns[1].operands[1]["value"],
                         42 | (0x1234 << 16))

    def test_unknown_instruction_named_not_guessed(self):
        # SDIV x0, x1, x2 is not modelled: named unknown.
        insns = decode_aarch64_ir(struct.pack("<I", 0x9AC20C20),
                                  0x1000)
        self.assertTrue(insns[0].unknown)
        self.assertEqual(insns[0].arch_mnemonic, "sdiv")

    def test_garbage_bounded(self):
        insns = decode_aarch64_ir(b"\xff" * 4096, 0x1000,
                                  max_insns=100)
        self.assertLessEqual(len(insns), 100)


class AArch64UnsupportedTest(unittest.TestCase):
    def test_unsupported_arch_available_false(self):
        result = recover_bodies(b"\x00" * 64, {"arch": "riscv64"},
                                {}, {}, {})
        self.assertFalse(result["available"])
        self.assertIn("riscv64", result["reason"])

    def test_big_endian_rejected_with_reason(self):
        result = recover_bodies(
            b"\x00" * 64,
            {"arch": "aarch64", "endian": "big"}, {}, {}, {})
        self.assertFalse(result["available"])
        self.assertIn("big-endian", result["reason"])


class AArch64FixtureTest(unittest.TestCase):
    def test_detection_constants_and_bodies(self):
        fmt, native, consts, attr, bodies = load_bodies(
            "sample_app.aarch64.so")
        self.assertEqual(fmt.get("arch_canonical"), "aarch64")
        self.assertGreater(len(native.get("functions") or []), 100)
        sections = {s.get("name"): s.get("constants") or []
                    for s in consts.get("sections") or []}
        self.assertGreater(len(sections.get("sample_app") or []), 10)
        self.assertTrue(attr.get("available"))
        self.assertTrue(bodies.get("available"))
        add = bodies["bodies"][("sample_app", "Calculator.add")]
        self.assertTrue(add["recovered"])
        self.assertIn("return self.base + value", add["lines"])
        # Error-handling body: safe_divide recovers the division;
        # the except path is either structured or named unknown.
        div = bodies["bodies"][("sample_app", "safe_divide")]
        self.assertTrue(any("a / b" in line
                            for line in div["lines"]))
        for body in bodies["bodies"].values():
            for line in body.get("lines") or []:
                self.assertNotIn("__code__", line)
                self.assertNotIn("__tstate__", line)


if __name__ == "__main__":
    unittest.main()
