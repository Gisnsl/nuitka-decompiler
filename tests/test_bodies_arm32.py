"""arm32 body-recovery tests (backend IR + real cross fixture)."""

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

from nuitka_decompiler.body_arm32 import decode_arm32_ir  # noqa: E402
from nuitka_decompiler.body_ir import ir_kind, profile_for_arch  # noqa: E402


class Arm32IRTest(unittest.TestCase):
    def test_profile(self):
        profile = profile_for_arch("armv7")
        self.assertEqual(profile.arch, "arm32")
        self.assertEqual(profile.ret_reg, "rdi")  # r0
        self.assertEqual(profile.ptr_size, 4)

    def test_arm_push_ldrd_bl_bx(self):
        code = struct.pack(
            "<IIIII",
            0xE92D4FF0,  # push {r4-r11, lr}
            0xE1C280D0,  # ldrd r8, r9, [r2]  (python_pars pair)
            0xE3A0002A,  # mov r0, #42
            0xEB00003F,  # bl +0x108
            0xE12FFF1E,  # bx lr
        )
        insns = decode_arm32_ir(code, 0x1000)
        self.assertFalse(any(i.unknown for i in insns))
        kinds = [ir_kind(i) for i in insns]
        self.assertIn("call", kinds)
        self.assertIn("return", kinds)
        # ldrd expands to two scaled loads: [rdx] and [rdx+8].
        loads = [i for i in insns if i.mnemonic == "mov"
                 and len(i.operands) == 2
                 and i.operands[1].get("base") == "rdx"]
        self.assertEqual([i.operands[1]["disp"] for i in loads],
                         [0, 8])

    def test_thumb_push_pop_and_bl(self):
        # push {r7, lr}; movs r0, #42; pop {r7, pc}
        code = struct.pack("<HHH", 0xB580, 0x202A, 0xBD80)
        insns = decode_arm32_ir(code, 0x1001, thumb=True)
        self.assertFalse(any(i.unknown for i in insns))
        self.assertEqual(insns[-1].mnemonic, "ret")

    def test_movw_movt_address(self):
        code = struct.pack(
            "<III",
            0xE3010234,  # movw r0, #0x1234
            0xE3400567,  # movt r0, #0x567
            0xE12FFF1E,  # bx lr
        )
        insns = decode_arm32_ir(code, 0x1000)
        self.assertEqual(insns[1].operands[1]["value"], 0x05671234)

    def test_garbage_bounded(self):
        insns = decode_arm32_ir(b"\xff" * 4096, 0x1000,
                                max_insns=100)
        self.assertLessEqual(len(insns), 100)
        insns = decode_arm32_ir(b"\xff" * 4096, 0x1001, thumb=True,
                                max_insns=100)
        self.assertLessEqual(len(insns), 100)


class Arm32UnsupportedTest(unittest.TestCase):
    def test_unsupported_arch_available_false(self):
        result = recover_bodies(b"\x00" * 64, {"arch": "mips"},
                                {}, {}, {})
        self.assertFalse(result["available"])
        self.assertIn("mips", result["reason"])


class Arm32FixtureTest(unittest.TestCase):
    def test_detection_constants_and_bodies(self):
        fmt, native, consts, attr, bodies = load_bodies(
            "sample_app.armv7-android.so")
        self.assertEqual(fmt.get("arch_canonical"), "arm32")
        self.assertGreater(len(native.get("functions") or []), 100)
        sections = {s.get("name"): s.get("constants") or []
                    for s in consts.get("sections") or []}
        self.assertGreater(len(sections.get("sample_app") or []), 10)
        self.assertTrue(bodies.get("available"))
        init = bodies["bodies"][("sample_app", "Calculator.__init__")]
        self.assertIn("self.base = base", init["lines"])
        div = bodies["bodies"][("sample_app", "safe_divide")]
        self.assertTrue(any("a / b" in line
                            for line in div["lines"]))
        # The module impl attribution points into data on this
        # target; it must be named, not decoded as code.
        module = bodies["bodies"][("sample_app", "<module>")]
        self.assertFalse(module["lines"])
        self.assertTrue(any("not in a code section" in u
                            for u in module["unknowns"]))


if __name__ == "__main__":
    unittest.main()
