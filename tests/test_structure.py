"""Tests for structure.py: basic blocks -> structured Python lines."""

import ast
import os
import sys
import unittest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "src"))

from nuitka_decompiler.structure import (  # noqa: E402
    structure_blocks, structure_blocks_detailed)


def jump(target):
    return {"kind": "jump", "target": target, "cond": None, "invert": False}


def cond(cond_text, target, invert=False):
    return {"kind": "cond", "target": target, "cond": cond_text,
            "invert": invert}


def ret():
    return {"kind": "return", "target": None, "cond": None, "invert": False}


def fall():
    return {"kind": "fallthrough", "target": None, "cond": None,
            "invert": False}


def block(addr, stmts, terminator):
    return {"addr": addr, "stmts": stmts, "terminator": terminator}


class StructureTest(unittest.TestCase):
    def assertStructures(self, blocks, expected=None):
        result = structure_blocks_detailed(blocks)
        self.assertEqual(result["reason"], "ok", result)
        lines = result["lines"]
        self.assertIsNotNone(lines)
        # Output must parse and compile as a function body.
        ast.parse("\n".join(lines))
        compile("def _f():\n" + "\n".join("    " + ln for ln in lines),
                "<test>", "exec")
        if expected is not None:
            self.assertEqual(lines, expected)
        return result

    def assertRejected(self, blocks, reason_prefix=None):
        result = structure_blocks_detailed(blocks)
        self.assertIsNone(result["lines"], result)
        self.assertIsNone(structure_blocks(blocks))
        if reason_prefix is not None:
            self.assertTrue(result["reason"].startswith(reason_prefix),
                            result["reason"])
        return result

    # -- basics ---------------------------------------------------------

    def test_empty_input_is_pass(self):
        self.assertStructures([], ["pass"])

    def test_empty_block_is_pass(self):
        self.assertStructures([block(0, [], fall())], ["pass"])

    def test_sequence(self):
        self.assertStructures([
            block(0, ["x = 1"], fall()),
            block(1, ["y = x + 1"], fall()),
            block(2, ["return y"], ret()),
        ], ["x = 1", "y = x + 1", "return y"])

    def test_bare_return_block(self):
        self.assertStructures([block(0, [], ret())], ["return"])

    def test_unreachable_layout_block_rejected(self):
        # Block 1 is jumped over and never targeted: unreachable.
        self.assertRejected([
            block(0, ["x = 1"], jump(2)),
            block(1, ["return 0"], ret()),
            block(2, ["return x"], ret()),
        ], "unreachable_block")

    # -- if -------------------------------------------------------------

    def test_if(self):
        # cond jumps to merge when true; body is the fallthrough.
        self.assertStructures([
            block(0, [], cond("x > 0", 2)),
            block(1, ["y = 1"], jump(2)),
            block(2, ["return y"], ret()),
        ], ["if not (x > 0):", "    y = 1", "return y"])

    def test_if_taken_body(self):
        result = self.assertStructures([
            block(0, [], cond("x > 0", 2)),
            block(1, ["return 0"], ret()),
            block(2, ["y = 1"], jump(3)),
            block(3, ["return y"], ret()),
        ])
        self.assertEqual(result["constructs"]["if"], 1)

    def test_if_else(self):
        result = self.assertStructures([
            block(0, [], cond("x > 0", 2)),
            block(1, ["y = 2"], jump(3)),
            block(2, ["y = 1"], jump(3)),
            block(3, ["return y"], ret()),
        ], ["if x > 0:", "    y = 1", "else:", "    y = 2", "return y"])
        self.assertEqual(result["constructs"]["if"], 1)

    def test_if_invert_negation(self):
        self.assertStructures([
            block(0, [], cond("not ready", 2, invert=True)),
            block(1, ["return 0"], ret()),
            block(2, ["return 1"], ret()),
        ], ["if ready:", "    return 1", "return 0"])

    def test_nested_if(self):
        result = self.assertStructures([
            block(0, [], cond("a", 4)),
            block(1, [], cond("b", 3)),
            block(2, ["y = 1"], jump(5)),
            block(3, ["y = 2"], jump(5)),
            block(4, ["y = 3"], jump(5)),
            block(5, ["return y"], ret()),
        ])
        self.assertEqual(result["constructs"]["if"], 2)
        self.assertIn("return y", result["lines"])

    def test_elif_chain_classify(self):
        result = self.assertStructures([
            block(0, [], cond("x < 0", 4)),
            block(1, [], cond("x == 0", 5)),
            block(2, ["return 'pos'"], ret()),
            block(4, ["return 'neg'"], ret()),
            block(5, ["return 'zero'"], ret()),
        ], ["if x < 0:", "    return 'neg'", "elif x == 0:",
            "    return 'zero'", "else:", "    return 'pos'"])
        self.assertEqual(result["constructs"]["if"], 2)

    def test_early_return_guard(self):
        self.assertStructures([
            block(0, [], cond("x is None", 3)),
            block(1, ["y = x + 1"], fall()),
            block(2, ["return y"], ret()),
            block(3, ["return 0"], ret()),
        ], ["if x is None:", "    return 0", "y = x + 1", "return y"])

    # -- while ----------------------------------------------------------

    def test_while_with_update(self):
        result = self.assertStructures([
            block(0, ["i = 0", "total = 0"], fall()),
            block(1, [], cond("i < 3", 4, invert=True)),
            block(2, ["total += i", "i += 1"], jump(1)),
            block(4, ["return total"], ret()),
        ], ["i = 0", "total = 0", "while i < 3:", "    total += i",
            "    i += 1", "return total"])
        self.assertEqual(result["constructs"]["while"], 1)

    def test_while_taken_to_body(self):
        self.assertStructures([
            block(0, ["i = 0"], fall()),
            block(1, [], cond("i < 3", 3)),
            block(2, ["return i"], ret()),
            block(3, ["i += 1"], jump(1)),
        ], ["i = 0", "while i < 3:", "    i += 1", "return i"])

    def test_while_empty_body_is_pass(self):
        self.assertStructures([
            block(0, [], cond("poll()", 2)),
            block(1, ["return 1"], ret()),
            block(2, [], jump(0)),
        ], ["while poll():", "    pass", "return 1"])

    def test_while_header_statements_run_each_iteration(self):
        result = self.assertStructures([
            block(0, ["y = fetch()"], cond("y", 2)),
            block(1, ["return 0"], ret()),
            block(2, ["process(y)"], jump(0)),
        ])
        self.assertEqual(result["lines"][0], "while True:")
        self.assertIn("    y = fetch()", result["lines"])
        self.assertIn("        break", result["lines"])

    def test_do_while_shape(self):
        result = self.assertStructures([
            block(0, ["i = 0"], fall()),
            block(1, ["i += 1"], fall()),
            block(2, [], cond("i < 3", 1)),
            block(3, ["return i"], ret()),
        ])
        self.assertIn("while True:", result["lines"])
        self.assertEqual(result["constructs"]["while"], 1)

    def test_if_inside_while(self):
        result = self.assertStructures([
            block(0, ["i = 0", "total = 0"], fall()),
            block(1, [], cond("i < 10", 6, invert=True)),
            block(2, [], cond("i % 2 == 0", 4)),
            block(3, ["total += 1"], jump(5)),
            block(4, ["total += 2"], jump(5)),
            block(5, ["i += 1"], jump(1)),
            block(6, ["return total"], ret()),
        ])
        self.assertEqual(result["constructs"]["while"], 1)
        self.assertEqual(result["constructs"]["if"], 1)
        self.assertIn("    if i % 2 == 0:", result["lines"])

    def test_break_and_continue(self):
        result = self.assertStructures([
            block(0, ["i = 0"], fall()),
            block(1, [], cond("i < 10", 7, invert=True)),
            block(2, ["i += 1"], fall()),
            block(3, [], cond("i == 3", 1)),      # continue
            block(4, [], cond("i == 8", 7)),      # break
            block(5, ["seen(i)"], jump(1)),
            block(7, ["return i"], ret()),
        ])
        self.assertIn("        continue", result["lines"])
        self.assertIn("        break", result["lines"])
        self.assertEqual(result["constructs"]["break"], 1)
        self.assertEqual(result["constructs"]["continue"], 1)

    def test_nested_loops_break_inner(self):
        result = self.assertStructures([
            block(0, ["i = 0"], fall()),
            block(1, [], cond("i < 3", 8, invert=True)),
            block(2, ["j = 0"], fall()),
            block(3, [], cond("j < 3", 6, invert=True)),
            block(4, [], cond("j == 1", 6)),      # break inner
            block(5, ["j += 1"], jump(3)),
            block(6, ["i += 1"], jump(1)),
            block(8, ["return i"], ret()),
        ])
        self.assertEqual(result["constructs"]["while"], 2)
        self.assertEqual(result["constructs"]["break"], 1)

    def test_self_loop_while_true(self):
        self.assertStructures([block(0, ["tick()"], jump(0))],
                              ["while True:", "    tick()"])

    # -- for --------------------------------------------------------------

    def test_for_like_iterator_pattern(self):
        result = self.assertStructures([
            block(0, ["_it = iter(xs)", "total = 0"], fall()),
            block(1, ["x = next(_it, None)"], cond("x is not None", 4,
                                                   invert=True)),
            block(2, ["total += x"], jump(1)),
            block(4, ["return total"], ret()),
        ])
        self.assertIn("for x in xs:", result["lines"])
        self.assertNotIn("x = next(_it, None)",
                         [ln.strip() for ln in result["lines"]])
        self.assertEqual(result["constructs"]["for"], 1)
        self.assertEqual(result["constructs"]["while"], 0)

    def test_for_marker(self):
        result = self.assertStructures([
            block(0, ["# for item in items:"], cond("_has_next", 3,
                                                    invert=True)),
            block(1, ["use(item)"], jump(0)),
            block(3, ["return 1"], ret()),
        ])
        self.assertEqual(result["lines"][0], "for item in items:")
        self.assertEqual(result["constructs"]["for"], 1)

    def test_next_without_exhaustion_cond_stays_while(self):
        result = self.assertStructures([
            block(0, ["_it = iter(xs)"], fall()),
            block(1, ["x = next(_it)"], cond("x < 10", 4, invert=True)),
            block(2, ["use(x)"], jump(1)),
            block(4, ["return x"], ret()),
        ])
        self.assertEqual(result["constructs"]["for"], 0)
        self.assertEqual(result["constructs"]["while"], 1)

    # -- try --------------------------------------------------------------

    def test_try_except_markers(self):
        result = self.assertStructures([
            block(0, ["# try:", "x = risky()"], jump(2)),
            block(1, ["# except ValueError:", "x = 0"], jump(2)),
            block(2, ["return x"], ret()),
        ], ["try:", "    x = risky()", "except ValueError:", "    x = 0",
            "return x"])
        self.assertEqual(result["constructs"]["try"], 1)

    def test_try_except_finally_with_body_blocks(self):
        result = self.assertStructures([
            block(0, ["# try:"], fall()),
            block(1, ["x = risky()"], jump(4)),
            block(2, ["# except ValueError as e:", "x = 0"], jump(4)),
            block(3, ["# finally:", "cleanup()"], jump(4)),
            block(4, ["return x"], ret()),
        ])
        self.assertIn("except ValueError as e:", result["lines"])
        self.assertIn("finally:", result["lines"])

    def test_try_not_invented_from_branches(self):
        result = self.assertStructures([
            block(0, [], cond("ok", 2)),
            block(1, ["x = 0"], jump(3)),
            block(2, ["x = risky()"], jump(3)),
            block(3, ["return x"], ret()),
        ])
        self.assertEqual(result["constructs"]["try"], 0)
        self.assertNotIn("try:", result["lines"])

    def test_orphan_except_rejected(self):
        self.assertRejected([
            block(0, ["x = 1"], fall()),
            block(1, ["# except ValueError:", "x = 0"], fall()),
            block(2, ["return x"], ret()),
        ], "orphan_except_block")

    def test_try_without_except_rejected(self):
        self.assertRejected([
            block(0, ["# try:", "x = risky()"], jump(1)),
            block(1, ["return x"], ret()),
        ], "try_without_except")

    # -- rejection cases ----------------------------------------------------

    def test_irreducible_cross_jumps_rejected(self):
        # Two-entry loop: entry can reach either loop block first.
        self.assertRejected([
            block(0, [], cond("start_at_b", 2)),
            block(1, ["a()"], cond("again_a", 2)),
            block(2, ["b()"], cond("again_b", 1)),
            block(3, ["return 0"], ret()),
        ])

    def test_unknown_target_rejected(self):
        self.assertRejected([block(0, [], jump(99))], "unknown_target")

    def test_duplicate_address_rejected(self):
        self.assertRejected([
            block(0, ["x = 1"], fall()),
            block(0, ["x = 2"], fall()),
        ], "duplicate_block_address")

    def test_missing_condition_rejected(self):
        self.assertRejected([
            block(0, [], {"kind": "cond", "target": 1, "cond": None,
                          "invert": False}),
            block(1, ["return 1"], ret()),
        ], "missing_condition")

    def test_unreachable_block_rejected(self):
        self.assertRejected([
            block(0, ["return 1"], ret()),
            block(1, ["return 2"], ret()),
        ], "unreachable_block")

    def test_invalid_statement_rejected(self):
        self.assertRejected([
            block(0, ["x = <unknown>"], fall()),
            block(1, ["return x"], ret()),
        ], "invalid_generated_python")

    def test_detailed_shape(self):
        result = structure_blocks_detailed([
            block(0, [], cond("x", 2)),
            block(1, ["y = 1"], jump(2)),
            block(2, ["return y"], ret()),
        ])
        self.assertEqual(set(result), {"lines", "reason", "constructs"})
        self.assertEqual(set(result["constructs"]),
                         {"if", "while", "for", "try", "break", "continue"})
        self.assertEqual(result["reason"], "ok")
        self.assertEqual(structure_blocks([
            block(0, [], cond("x", 2)),
            block(1, ["y = 1"], jump(2)),
            block(2, ["return y"], ret()),
        ]), result["lines"])


if __name__ == "__main__":
    unittest.main()
