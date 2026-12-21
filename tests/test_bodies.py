"""Tests for x86decode.py and bodies.py.

Decoder tests use hand-assembled byte sequences.  The body-lifting
test runs against the real stripped sample fixture when present and
is skipped otherwise; it asserts what is actually measured today
(Calculator.add fully recovered, classify structured with the three
return values), not an aspirational result.
"""

import os
import random
import sys
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "src"))

from nuitka_decompiler.bodies import recover_bodies  # noqa: E402
from nuitka_decompiler.x86decode import decode, decode_one  # noqa: E402

FIXTURE = os.path.join(
    os.path.dirname(__file__), "..", "fixtures", "build", "module",
    "sample_app.cpython-312-x86_64-linux-gnu.so")


class DecodeTests(unittest.TestCase):
    def test_endbr64(self):
        ins = decode_one(bytes.fromhex("f30f1efa"), 0x1000)
        self.assertEqual(ins.mnemonic, "endbr64")
        self.assertEqual(ins.size, 4)
        self.assertFalse(ins.unknown)

    def test_mov_rip_relative(self):
        # mov 0x10(%rip),%rax  -> target = addr + 7 + 0x10
        ins = decode_one(bytes.fromhex("488b0510000000"), 0x2000)
        self.assertEqual(ins.mnemonic, "mov")
        self.assertEqual(ins.operands[0]["name"], "rax")
        self.assertEqual(ins.operands[1]["kind"], "mem")
        self.assertEqual(ins.operands[1]["rip_target"], 0x2000 + 7 + 0x10)

    def test_lea_stack_slot(self):
        # lea -0x20(%rbp),%rsi
        ins = decode_one(bytes.fromhex("488d75e0"), 0)
        self.assertEqual(ins.mnemonic, "lea")
        self.assertEqual(ins.operands[1]["base"], "rbp")
        self.assertEqual(ins.operands[1]["disp"], -0x20)

    def test_call_rel32(self):
        ins = decode_one(bytes.fromhex("e8fb0f0000"), 0x3000)
        self.assertEqual(ins.mnemonic, "call")
        self.assertEqual(ins.operands[0]["value"], 0x3000 + 5 + 0xFFB)

    def test_jcc_and_cmp_test(self):
        ins = decode_one(bytes.fromhex("4883f801"), 0)  # cmp $1,%rax
        self.assertEqual(ins.mnemonic, "cmp")
        self.assertEqual(ins.operands[1]["value"], 1)
        ins = decode_one(bytes.fromhex("0f84e9000000"), 0x100)
        self.assertEqual(ins.mnemonic, "je")
        self.assertEqual(ins.operands[0]["value"], 0x100 + 6 + 0xE9)
        ins = decode_one(bytes.fromhex("4885c0"), 0)  # test %rax,%rax
        self.assertEqual(ins.mnemonic, "test")

    def test_push_pop_ret_nop(self):
        blob = bytes.fromhex("55" "53" "90" "5b" "5d" "c3")
        insns = decode(blob, 0)
        self.assertEqual([i.mnemonic for i in insns],
                         ["push", "push", "nop", "pop", "pop", "ret"])

    def test_movzx_and_mem_disp(self):
        # movzbl 0x8(%rax),%ecx
        ins = decode_one(bytes.fromhex("0fb64808"), 0)
        self.assertEqual(ins.mnemonic, "movzx")
        self.assertEqual(ins.operands[1]["base"], "rax")
        self.assertEqual(ins.operands[1]["disp"], 8)

    def test_mov_imm64_and_indirect_call(self):
        ins = decode_one(bytes.fromhex("48b88877665544332211"), 0)
        self.assertEqual(ins.mnemonic, "mov")
        self.assertEqual(ins.operands[1]["value"], 0x1122334455667788)
        ins = decode_one(bytes.fromhex("ffd0"), 0)  # call *%rax
        self.assertEqual(ins.mnemonic, "call")
        self.assertEqual(ins.operands[0]["kind"], "reg")

    def test_unknown_byte_skips_one(self):
        insns = decode(bytes([0x62, 0x90, 0xC3]), 0)
        # 0x62 is EVEX-prefixed here; whatever it decodes as, the sweep
        # must cover every byte exactly once without hanging.
        self.assertEqual(sum(i.size for i in insns), 3)
        ins = decode_one(bytes([0xFF]), 0)  # truncated group5
        self.assertTrue(ins.unknown)
        self.assertEqual(ins.size, 1)

    def test_sse_pair_moves_named(self):
        # movhps %xmm0,(%rsp) / movlps %xmm0,(%rsp) store one half
        # of an xmm pair; punpcklqdq merges low halves.  The lifter
        # tracks argument pairs through these, so they must decode
        # with real names, not as generic "sse".
        ins = decode_one(bytes.fromhex("0f170424"), 0)
        self.assertEqual(ins.mnemonic, "movhps")
        ins = decode_one(bytes.fromhex("0f130424"), 0)
        self.assertEqual(ins.mnemonic, "movlps")
        ins = decode_one(bytes.fromhex("660f6cc1"), 0)
        self.assertEqual(ins.mnemonic, "punpcklqdq")

    def test_random_data_never_crashes_and_covers(self):
        rng = random.Random(1234)
        for _ in range(50):
            blob = bytes(rng.randrange(256) for _ in range(512))
            insns = decode(blob, 0x4000)
            self.assertEqual(sum(i.size for i in insns), len(blob))
            addrs = [i.addr for i in insns]
            self.assertEqual(addrs, sorted(addrs))


class RecoverBodiesGuardTests(unittest.TestCase):
    def test_random_data_no_crash(self):
        rng = random.Random(7)
        data = bytes(rng.randrange(256) for _ in range(8192))
        result = recover_bodies(data, {"arch": "x86_64"}, {}, {}, [])
        self.assertIn("available", result)
        self.assertEqual(result["bodies"], {})

    def test_wrong_arch_unavailable(self):
        # arm64/aarch64/arm32/x86-32 are supported since the arch round;
        # a genuinely unsupported arch must still refuse with a named reason.
        result = recover_bodies(b"\x00" * 64, {"arch": "riscv64"},
                                {}, {}, [])
        self.assertFalse(result["available"])
        self.assertIn("riscv64", result["reason"])


@unittest.skipUnless(os.path.exists(FIXTURE), "sample fixture missing")
class RealSampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from nuitka_decompiler.attribute import attribute_functions
        from nuitka_decompiler.constants import locate_and_parse
        from nuitka_decompiler.detect import detect_format
        from nuitka_decompiler.native import analyze_native
        with open(FIXTURE, "rb") as fh:
            cls.data = fh.read()
        cls.fmt = detect_format(cls.data)
        cls.native_info = analyze_native(FIXTURE, cls.data, cls.fmt)
        cls.sections = locate_and_parse(cls.data, cls.fmt)["sections"]
        cls.attribution = attribute_functions(
            cls.data, cls.fmt, cls.native_info, cls.sections)
        cls.result = recover_bodies(
            cls.data, cls.fmt, cls.native_info, cls.attribution,
            cls.sections)

    def test_bodies_available_for_all_attributed(self):
        self.assertTrue(self.result["available"], self.result["reason"])
        self.assertEqual(len(self.result["bodies"]), 9)

    def test_calculator_add_fully_recovered(self):
        body = self.result["bodies"][("sample_app", "Calculator.add")]
        self.assertTrue(body["recovered"], body)
        self.assertEqual(body["lines"], ["return self.base + value"])

    def test_classify_recovers_three_outcomes(self):
        body = self.result["bodies"][("sample_app", "classify")]
        text = "\n".join(body["lines"])
        for word in ("negative", "zero", "positive"):
            self.assertIn(word, text)
        self.assertIn("number", text)

    def test_module_body_present_with_named_unknowns(self):
        body = self.result["bodies"][("sample_app", "<module>")]
        # Module-level items that are not recovered must be named,
        # never silently dropped or invented.
        self.assertTrue(body["lines"] or body["unknowns"])
        for unknown in body["unknowns"]:
            self.assertIsInstance(unknown, str)
            self.assertTrue(unknown)

    def test_calculator_init_fully_recovered(self):
        body = self.result["bodies"][("sample_app",
                                      "Calculator.__init__")]
        self.assertTrue(body["recovered"], body)
        self.assertIn("self.base = base", body["lines"])
        text = "\n".join(body["lines"])
        self.assertNotIn("__nuitka_unknown__", text)
        self.assertNotIn("if not None", text)

    def test_describe_format_parts_recovered(self):
        body = self.result["bodies"][("sample_app",
                                      "Calculator.describe")]
        self.assertTrue(body["recovered"], body)
        text = "\n".join(body["lines"])
        self.assertIn("Calculator(base=", text)
        self.assertIn("format(self.base, '')", text)

    def test_safe_divide_try_except_recovered(self):
        body = self.result["bodies"][("sample_app", "safe_divide")]
        self.assertTrue(body["recovered"], body)
        self.assertEqual(body["lines"], [
            "try:",
            "    return a / b",
            "except ZeroDivisionError:",
            "    return None",
        ])

    def test_total_loop_partial_with_named_unknowns(self):
        body = self.result["bodies"][("sample_app", "total")]
        text = "\n".join(body["lines"])
        self.assertIn("iter(values)", text)
        if not body["recovered"]:
            self.assertTrue(body["unknowns"])

    def test_main_print_and_calls_visible(self):
        body = self.result["bodies"][("sample_app", "main")]
        text = "\n".join(body["lines"])
        self.assertIn("print(", text)
        self.assertIn("classify(", text)
        if not body["recovered"]:
            self.assertTrue(body["unknowns"])

    def test_every_body_declares_state(self):
        for key, body in self.result["bodies"].items():
            self.assertIn(body["confidence"],
                          ("high", "medium", "low"), key)
            if not body["recovered"]:
                self.assertTrue(body["unknowns"], key)


if __name__ == "__main__":
    unittest.main()
