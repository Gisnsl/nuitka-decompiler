"""x86-32 body-recovery tests (backend IR + real cross fixture)."""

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

from nuitka_decompiler.body_ir import ir_kind, profile_for_arch  # noqa: E402
from nuitka_decompiler.body_x86_32 import decode_x86_32_ir  # noqa: E402


class X86_32IRTest(unittest.TestCase):
    def test_profile_cdecl(self):
        profile = profile_for_arch("i686")
        self.assertEqual(profile.arch, "x86")
        self.assertEqual(profile.arg_regs, ())  # cdecl stack args
        self.assertEqual(profile.ret_reg, "rax")  # eax
        self.assertEqual(profile.pars_slot_key, 24)

    def test_pic_got_and_cdecl_slots(self):
        code = bytes.fromhex(
            "55"            # push ebp
            "89e5"          # mov ebp, esp
            "e800000000"    # call next
            "5b"            # pop ebx
            "81c300100000"  # add ebx, 0x1000 (GOT base)
            "8b4310"        # mov eax, [ebx+0x10] (GOT slot)
            "8b4508"        # mov eax, [ebp+8] (first cdecl arg)
            "ffd0"          # call eax
            "c9"            # leave
            "c3"            # ret
        )
        insns = decode_x86_32_ir(code, 0x1000)
        self.assertFalse(any(i.unknown for i in insns))
        got = [i for i in insns if len(i.operands) == 2
               and i.operands[1].get("rip_target") is not None]
        self.assertTrue(got)
        # [ebp+8] presents scaled as [rbp+16] (virtual slot layout).
        slot = [i for i in insns if len(i.operands) == 2
                and i.operands[1].get("base") == "rbp"]
        self.assertEqual(slot[0].operands[1]["disp"], 16)
        kinds = [ir_kind(i) for i in insns]
        self.assertIn("call", kinds)
        self.assertIn("return", kinds)

    def test_garbage_bounded(self):
        insns = decode_x86_32_ir(b"\xff" * 4096, 0x1000,
                                 max_insns=100)
        self.assertLessEqual(len(insns), 100)


class X86_32UnsupportedTest(unittest.TestCase):
    def test_unsupported_arch_available_false(self):
        result = recover_bodies(b"\x00" * 64, {"arch": "ppc64"},
                                {}, {}, {})
        self.assertFalse(result["available"])
        self.assertIn("ppc64", result["reason"])


class X86_32FixtureTest(unittest.TestCase):
    def test_detection_constants_and_bodies(self):
        fmt, native, consts, attr, bodies = load_bodies(
            "sample_app.i686-android.so")
        self.assertEqual(fmt.get("arch_canonical"), "x86")
        self.assertGreater(len(native.get("functions") or []), 100)
        sections = {s.get("name"): s.get("constants") or []
                    for s in consts.get("sections") or []}
        self.assertGreater(len(sections.get("sample_app") or []), 10)
        self.assertTrue(bodies.get("available"))
        add = bodies["bodies"][("sample_app", "Calculator.add")]
        self.assertTrue(add["recovered"])
        self.assertIn("return self.base + value", add["lines"])
        div = bodies["bodies"][("sample_app", "safe_divide")]
        self.assertTrue(any("a / b" in line
                            for line in div["lines"]))
        module = bodies["bodies"][("sample_app", "<module>")]
        self.assertFalse(module["lines"])
        self.assertTrue(any("not in a code section" in u
                            for u in module["unknowns"]))


if __name__ == "__main__":
    unittest.main()
