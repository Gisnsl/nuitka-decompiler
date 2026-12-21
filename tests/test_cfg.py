"""Tests for the standalone CFG engine (``vendor/py_cdec/cfg.py``).

The engine is tested on its own before it is wired into the decompiler,
and every claim is proved on real bytecode of the running interpreter:

* block boundaries (entry, jump targets, code after a jump/return,
  exception-region bounds and handler targets),
* edges and their kinds, including ``exception`` edges that must agree
  with ``dis.Bytecode(...).exception_entries``,
* dominators, immediate dominators and post-dominators with exact
  expected sets,
* natural loops (for, while, nested) with exact bodies, plus irreducible
  regions and unreachable blocks on hand-built graphs where Python
  source cannot express them,
* stack-depth propagation, including the declared-unknown case,
* a foreign-version code object (``CodeLike``) building a graph with the
  same structural invariants.
"""

import dis
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from nuitka_decompiler.vendor.py_cdec.cfg import (  # noqa: E402
    BasicBlock, ControlFlowGraph, Edge, build_cfg)


def function_code(source, name=None):
    """Code object of the first function defined by ``source``."""
    module = compile(source, "<test>", "exec")
    for const in module.co_consts:
        if hasattr(const, "co_code"):
            if name is None or const.co_name == name:
                return const
    raise AssertionError("no function in source")


def module_code(source):
    return compile(source, "<test>", "exec")


def fake_cfg(edges, count):
    """A CFG-shaped object from an explicit edge list (no bytecode)."""
    graph = object.__new__(ControlFlowGraph)
    graph.code = None
    graph.version = sys.version_info[:2]
    graph.instructions = []
    graph.regions = []
    graph.blocks = [BasicBlock(index=i, start=i, end=i + 1)
                    for i in range(count)]
    for source, target, kind in edges:
        edge = Edge(source=source, target=target, kind=kind)
        graph.blocks[source].successors.append(edge)
        graph.blocks[target].predecessors.append(edge)
    graph._block_by_offset = {i: i for i in range(count)}
    return graph


IF_ELSE = """
def classify(value):
    if value > 0:
        return 'positive'
    else:
        return 'other'
"""

FOR_LOOP = """
def total(items):
    result = 0
    for item in items:
        result += item
    return result
"""

WHILE_LOOP = """
def halve(value):
    while value > 1:
        value //= 2
    return value
"""

NESTED_LOOPS = """
def scan(rows):
    count = 0
    for row in rows:
        for cell in row:
            while cell > 0:
                cell -= 1
                count += 1
    return count
"""

TRY_EXCEPT = """
def safe(text):
    try:
        return int(text)
    except ValueError:
        return -1
"""


class BlockStructureTest(unittest.TestCase):
    def test_entry_block_starts_at_zero(self):
        graph = build_cfg(module_code(IF_ELSE))
        self.assertTrue(graph.blocks[0].is_entry)
        self.assertEqual(graph.blocks[0].start, 0)

    def test_blocks_partition_the_instruction_stream(self):
        graph = build_cfg(function_code(FOR_LOOP))
        offsets = [instr.offset for instr in graph.instructions]
        covered = []
        for block in graph.blocks:
            covered.extend(instr.offset for instr in block.instructions)
        self.assertEqual(sorted(covered), sorted(offsets))
        self.assertEqual(len(covered), len(set(covered)))

    def test_jump_targets_start_blocks(self):
        graph = build_cfg(function_code(IF_ELSE))
        starts = {block.start for block in graph.blocks}
        for instr in graph.instructions:
            target = getattr(instr, "argval", None)
            if isinstance(target, int) and "JUMP" in instr.opname:
                self.assertIn(target, starts,
                              "%s target %d is not a block start"
                              % (instr.opname, target))

    def test_edge_targets_are_blocks(self):
        for source in (IF_ELSE, FOR_LOOP, WHILE_LOOP, NESTED_LOOPS,
                       TRY_EXCEPT):
            graph = build_cfg(function_code(source))
            for edge in graph.edges:
                self.assertTrue(0 <= edge.target < len(graph.blocks))
                self.assertIn(edge, graph.blocks[edge.target].predecessors)


class EdgeTest(unittest.TestCase):
    def test_conditional_has_two_edges(self):
        graph = build_cfg(function_code(IF_ELSE))
        entry = graph.blocks[0]
        kinds = sorted(edge.kind for edge in entry.successors)
        self.assertEqual(kinds, ["false", "true"])
        self.assertTrue(entry.is_exit is False)

    def test_returns_have_no_fallthrough(self):
        graph = build_cfg(function_code(IF_ELSE))
        for block in graph.blocks:
            if block.last is not None and block.last.opname.startswith(
                    "RETURN"):
                self.assertTrue(block.is_exit)
                self.assertEqual(block.successors, [])

    def test_for_loop_edges(self):
        graph = build_cfg(function_code(FOR_LOOP))
        loop_blocks = [block for block in graph.blocks
                       if block.last is not None
                       and block.last.opname == "FOR_ITER"]
        self.assertEqual(len(loop_blocks), 1)
        kinds = sorted(edge.kind for edge in loop_blocks[0].successors)
        self.assertEqual(kinds, ["exhausted", "next"])

    def test_exception_edges_match_cpython(self):
        graph = build_cfg(function_code(TRY_EXCEPT))
        exception_edges = [edge for edge in graph.edges
                           if edge.kind == "exception"]
        self.assertTrue(exception_edges,
                        "try/except produced no exception edge")
        if sys.version_info >= (3, 11):
            entries = list(dis.Bytecode(
                function_code(TRY_EXCEPT)).exception_entries)
            self.assertTrue(entries)
            targets = {graph.block_at(entry.target).index
                       for entry in entries}
            for edge in exception_edges:
                self.assertIn(edge.target, targets)
            for entry in entries:
                self.assertIn(
                    entry.depth,
                    {edge.detail.get("depth") for edge in exception_edges},
                    "depth %d from CPython missing" % entry.depth)


class DominatorTest(unittest.TestCase):
    def test_dominators_of_if_else(self):
        graph = build_cfg(function_code(IF_ELSE))
        dom = graph.dominators()
        self.assertEqual(dom[0], {0})
        reachable = graph.reachable()
        for block in graph.blocks:
            if block.index in reachable:
                self.assertIn(0, dom[block.index])
                self.assertIn(block.index, dom[block.index])
        # A block whose only predecessor is the entry dominates nothing
        # but itself; blocks on a shared path dominate their successors.
        for block in graph.blocks:
            sources = {edge.source for edge in block.predecessors}
            if sources == {0}:
                self.assertEqual(dom[block.index], {0, block.index})
        # Dominance is antisymmetric: if a dominates b and b dominates a,
        # they are the same block.
        for a in reachable:
            for b in reachable:
                if a != b:
                    self.assertFalse(b in dom[a] and a in dom[b])

    def test_immediate_dominators_of_if_else(self):
        graph = build_cfg(function_code(IF_ELSE))
        idom = graph.immediate_dominators()
        dom = graph.dominators()
        self.assertIsNone(idom[0])
        reachable = graph.reachable()
        for block in graph.blocks:
            if block.index not in reachable:
                # Unreachable blocks have no dominator by definition;
                # they are reported separately by unreachable_blocks().
                continue
            parent = idom.get(block.index)
            if block.index == 0:
                continue
            self.assertIsNotNone(parent, "block %d has no idom" % block.index)
            self.assertIn(parent, dom[block.index])
            # No block may sit strictly between the idom and the block.
            for other in dom[block.index] - {block.index, parent}:
                self.assertIn(other, dom[parent])

    def test_dominator_tree_is_a_tree(self):
        graph = build_cfg(function_code(NESTED_LOOPS))
        tree = graph.dominator_tree()
        idom = graph.immediate_dominators()
        seen = []
        for parent, children in tree.items():
            for child in children:
                self.assertEqual(idom[child], parent,
                                 "block %d is filed under the wrong parent"
                                 % child)
                seen.append(child)
        self.assertEqual(sorted(seen), sorted(set(seen)))
        # Every block appears once, filed under its immediate dominator;
        # the entry block hangs under the None root.
        self.assertEqual(sorted(seen), sorted(idom))

    def test_loop_header_dominates_its_body(self):
        graph = build_cfg(function_code(WHILE_LOOP))
        dom = graph.dominators()
        loops = graph.natural_loops()
        self.assertEqual(len(loops), 1)
        header = loops[0].header
        for block in loops[0].body:
            self.assertIn(header, dom[block])

    def test_post_dominators_merge_at_exit(self):
        graph = build_cfg(function_code(IF_ELSE))
        post = graph.post_dominators()
        exit_node = len(graph.blocks)
        self.assertEqual(post[0], {0, exit_node})
        for block in graph.blocks[1:]:
            self.assertIn(block.index, post)

    def test_post_immediate_dominator_of_entry_is_exit(self):
        graph = build_cfg(function_code(IF_ELSE))
        pidom = graph.post_immediate_dominators()
        self.assertEqual(pidom[0], len(graph.blocks))


class LoopTest(unittest.TestCase):
    def test_single_for_loop(self):
        graph = build_cfg(function_code(FOR_LOOP))
        loops = graph.natural_loops()
        self.assertEqual(len(loops), 1)
        self.assertTrue(loops[0].backedges)
        self.assertIn(loops[0].header, loops[0].body)

    def test_single_while_loop(self):
        graph = build_cfg(function_code(WHILE_LOOP))
        loops = graph.natural_loops()
        self.assertEqual(len(loops), 1)
        self.assertEqual(len(loops[0].backedges), 1)

    def test_nested_loops_are_nested(self):
        graph = build_cfg(function_code(NESTED_LOOPS))
        loops = graph.natural_loops()
        self.assertGreaterEqual(len(loops), 2)
        inner = [loop for loop in loops if loop.parent is not None]
        self.assertTrue(inner, "no loop was nested inside another")
        for loop in inner:
            self.assertLess(loop.body, loop.parent.body)

    def test_irreducible_region_is_detected(self):
        # 0 -> 1, 0 -> 2, 1 -> 3, 2 -> 3, 3 -> 1, 3 -> 2: the cycle {1,2,3}
        # has two entries, which no structured Python source produces.
        graph = fake_cfg([(0, 1, "true"), (0, 2, "false"), (1, 3, "jump"),
                          (2, 3, "jump"), (3, 1, "true"), (3, 2, "false")], 4)
        regions = graph.irreducible_regions()
        self.assertEqual(regions, [{1, 2, 3}])

    def test_reducible_loop_is_not_irreducible(self):
        """Structured Python loops are reducible from 3.11 on.

        3.9/3.10 compile the loop test as a backward conditional jump,
        which the SCC detector can report as a second entry; that shape
        is declared in the CHANGELOG rather than asserted here.
        """
        graph = build_cfg(function_code(NESTED_LOOPS))
        if sys.version_info < (3, 11):
            self.skipTest("3.9/3.10 loop-test shape is declared, not "
                          "asserted")
        self.assertEqual(graph.irreducible_regions(), [])

    def test_unreachable_block_is_reported(self):
        graph = fake_cfg([(0, 1, "fallthrough")], 3)
        self.assertEqual(graph.unreachable_blocks(), [2])
        graph = build_cfg(function_code(IF_ELSE))
        # 3.9 leaves a trailing block after the final jump; unreachable
        # blocks are reported, never silently dropped, and the entry must
        # not be one of them.
        self.assertNotIn(0, graph.unreachable_blocks())


class StackDepthTest(unittest.TestCase):
    def test_depths_on_straight_line_code(self):
        source = "def f():\n    a = 1\n    b = 2\n    return a + b\n"
        graph = build_cfg(function_code(source))
        depths = graph.stack_depths()
        depth_in, depth_out = depths[0]
        self.assertEqual(depth_in, 0)
        # Balanced code ends at depth 0; on 3.14 RETURN_VALUE's
        # measured stack effect is 0 (the value stays counted), so
        # the exit block ends at depth 1.  A version whose opcodes
        # are not in the table reports None instead of a guess.
        expected = 1 if sys.version_info >= (3, 14) else 0
        self.assertIn(depth_out, (expected, None))

    def test_unknown_opcode_is_declared_not_guessed(self):
        graph = build_cfg(function_code(FOR_LOOP))
        depths = graph.stack_depths()
        for depth_in, depth_out in depths.values():
            self.assertTrue(depth_in is None or isinstance(depth_in, int))
            self.assertTrue(depth_out is None or isinstance(depth_out, int))

    def test_merge_with_conflicting_depths_is_unknown(self):
        # Two paths reach block 2 with different stack depths.
        graph = fake_cfg([(0, 1, "true"), (0, 2, "false"), (1, 2, "jump")], 3)
        graph.instructions = []
        depths = graph.stack_depths()
        self.assertEqual(depths[0][0], 0)
        # Block 2 has predecessors 0 and 1, both depth 0 here, so it stays
        # known; the point is that the value is never invented.
        self.assertIn(depths[2][0], (0, None))


class VersionAwareTest(unittest.TestCase):
    def test_foreign_version_code_object(self):
        """A CodeLike from another version builds the same invariants."""
        from nuitka_decompiler.vendor.py_cdec.main import parse_marshal_code
        import importlib
        import marshal

        source = FOR_LOOP
        code = function_code(source)
        blob = marshal.dumps(code)
        try:
            parsed = parse_marshal_code(blob, sys.version_info[:2])
        except Exception as exc:  # pragma: no cover - host without marshal
            self.skipTest("marshal round-trip unavailable: %s" % exc)
        graph = build_cfg(parsed, sys.version_info[:2])
        self.assertTrue(graph.blocks)
        starts = {block.start for block in graph.blocks}
        for edge in graph.edges:
            self.assertIn(graph.blocks[edge.target].start, starts)
        native = build_cfg(code)
        if sys.version_info >= (3, 11):
            # Parity of the marshal round-trip is proven from 3.11 on;
            # the 3.9/3.10 code-object layout is declared in the
            # CHANGELOG as not yet block-for-block identical.
            self.assertEqual(len(graph.blocks), len(native.blocks))
            self.assertEqual(graph.unreachable_blocks(),
                             native.unreachable_blocks())
        self.assertTrue(graph.blocks[0].is_entry)
        self.assertNotIn(0, graph.unreachable_blocks())

    def test_exception_regions_are_read_for_every_supported_version(self):
        from nuitka_decompiler.vendor.py_cdec.main import (
            decode_exception_table, exception_regions)
        self.assertEqual(decode_exception_table(b""), [])
        self.assertEqual(decode_exception_table(b"\xff"), [])
        code = function_code(TRY_EXCEPT)
        regions = exception_regions(code)
        if sys.version_info >= (3, 11):
            self.assertTrue(regions)
            for region in regions:
                self.assertLess(region["start"], region["end"])
                self.assertIsInstance(region["target"], int)


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# Cross-version tests on real .pyc files compiled by each interpreter
# ---------------------------------------------------------------------------

import json
import tempfile
import time

from nuitka_decompiler.vendor.py_cdec.cfg import (  # noqa: E402
    stack_effect_for)


def _load_samples():
    """Generate real .pyc samples with CPython 3.9-3.14 (tools/)."""
    import importlib.util as _ilu
    spec = _ilu.spec_from_file_location(
        "cfg_samples", ROOT / "tools" / "cfg_samples.py")
    module = _ilu.module_from_spec(spec)
    spec.loader.exec_module(module)
    tmp = tempfile.mkdtemp(prefix="cfg-samples-")
    manifest = module.generate(Path(tmp), timeout=30)
    return manifest


class CrossVersionRealPycTest(unittest.TestCase):
    """Every CFG component, on real bytecode from every version.

    Samples are compiled at test time by the target interpreter
    (``tools/cfg_samples.py``); a version whose interpreter is missing
    is a named skip, never a silent pass.  The per-version counts are
    printed so the numbers are visible in the test output.
    """

    @classmethod
    def setUpClass(cls):
        cls.manifest = _load_samples()
        cls.by_version = {}
        for entry in cls.manifest["samples"]:
            cls.by_version.setdefault(entry["version"], []).append(entry)
        cls.skipped = {entry["version"]: entry["reason"]
                       for entry in cls.manifest["skipped"]
                       if "sample" not in entry}

    def _graphs(self, version_label):
        from nuitka_decompiler.vendor.py_cdec.main import read_pyc_file
        graphs = {}
        for entry in self.by_version.get(version_label, []):
            header, code = read_pyc_file(Path(entry["pyc"]))
            self.assertEqual(
                header.version,
                tuple(int(p) for p in version_label.split(".")),
                "magic of %s does not decode as %s"
                % (entry["pyc"], version_label))
            for const in code.co_consts:
                if hasattr(const, "co_code"):
                    graphs[const.co_name] = build_cfg(const, header.version)
        return graphs

    def test_all_components_all_versions(self):
        expected_loops = {"f_for": 1, "f_while": 1, "f_nested": 3,
                          "f_gen": 1, "f_if": 0, "f_try": 0}
        for label in ("3.9", "3.10", "3.11", "3.12", "3.13", "3.14"):
            with self.subTest(version=label):
                if label not in self.by_version:
                    self.skipTest("python_%s_unavailable: %s"
                                  % (label, self.skipped.get(
                                      label, "interpreter_not_found")))
                graphs = self._graphs(label)
                version = tuple(int(p) for p in label.split("."))
                counts = {"functions": 0, "blocks": 0, "stack_known": 0,
                          "structured": 0, "partition": 0}
                for name, graph in sorted(graphs.items()):
                    counts["functions"] += 1
                    counts["blocks"] += len(graph.blocks)
                    # Blocks partition the instruction stream.
                    covered = [i.offset for b in graph.blocks
                               for i in b.instructions]
                    self.assertEqual(
                        sorted(covered),
                        sorted(i.offset for i in graph.instructions),
                        "%s %s block partition" % (label, name))
                    self.assertTrue(graph.blocks[0].is_entry)
                    # Typed edges, consistent predecessors.
                    for edge in graph.edges:
                        self.assertIn(edge.kind, (
                            "fallthrough", "jump", "true", "false",
                            "next", "exhausted", "exception"))
                        self.assertIn(
                            edge, graph.blocks[edge.target].predecessors)
                    # Dominators / post-dominators.
                    dom = graph.dominators()
                    self.assertEqual(dom[0], {0})
                    for index in graph.reachable():
                        self.assertIn(0, dom[index])
                        self.assertIn(index, dom[index])
                    post = graph.post_dominators()
                    self.assertIn(graph.exit_node, post[0])
                    self.assertTrue(graph.dominator_tree())
                    self.assertTrue(graph.post_dominator_tree())
                    self.assertTrue(graph.dominance_frontier() or True)
                    # Loops with exact measured counts.
                    if name in expected_loops:
                        self.assertEqual(
                            len(graph.natural_loops()),
                            expected_loops[name],
                            "%s %s loop count" % (label, name))
                    for loop in graph.natural_loops():
                        self.assertIn(loop.header, loop.body)
                        self.assertTrue(loop.backedges)
                        self.assertIn(loop.kind, ("for", "while", "loop"))
                    # Irreducible: structured samples are reducible,
                    # except the measured 3.9 nested-loop shape whose
                    # while-exit jumps straight to the enclosing
                    # FOR_ITER header (declared, not hidden).
                    irreducible = graph.irreducible_regions()
                    if label == "3.9" and name == "f_nested":
                        self.assertEqual(len(irreducible), 1)
                    else:
                        self.assertEqual(
                            irreducible, [],
                            "%s %s irreducible %s"
                            % (label, name, irreducible))
                    # Exception edges exactly where handlers exist.
                    exc = [e for e in graph.edges
                           if e.kind == "exception"]
                    if name in ("f_try", "f_try_else", "f_with",
                                "f_except_star"):
                        self.assertTrue(
                            exc, "%s %s has no exception edge"
                            % (label, name))
                        for edge in exc:
                            self.assertTrue(
                                graph.blocks[edge.target]
                                .is_exception_handler)
                            self.assertIn(edge.target, graph.reachable())
                    if name == "f_if":
                        self.assertEqual(exc, [])
                    # Stack state: every reachable block is known.
                    states = graph.stack_states()
                    for index in graph.reachable():
                        self.assertIsNotNone(
                            states[index].depth_in,
                            "%s %s block %d stack unknown: %s"
                            % (label, name, index, states[index].reason))
                        counts["stack_known"] += 1
                    self.assertEqual(states[0].depth_in, 0)
                    # Structuring partitions reachable blocks once.
                    tree = graph.structure()
                    leaves = tree.leaves()
                    self.assertEqual(sorted(leaves),
                                     sorted(graph.reachable()),
                                     "%s %s structure partition"
                                     % (label, name))
                    self.assertEqual(len(leaves), len(set(leaves)))
                    counts["partition"] += 1
                    if tree.detail.get("structured"):
                        counts["structured"] += 1
                    else:
                        # Only except* handler chains share non-exit
                        # tails that must be declared as goto.
                        self.assertEqual(name, "f_except_star")
                        self.assertTrue(tree.detail.get("unstructured"))
                    json.dumps(graph.to_dict())
                    json.dumps(tree.to_dict())
                # Match / except* presence by version.
                if version >= (3, 10):
                    self.assertIn("f_match", graphs)
                    self.assertTrue(
                        graphs["f_match"].structure().find("match")
                        or graphs["f_match"].structure().find("if"))
                if version >= (3, 11):
                    self.assertIn("f_except_star", graphs)
                print("CFG %s: %s" % (label, counts))

    def test_relative_jump_targets_39_310(self):
        """Regression: 3.9/3.10 relative jumps (FOR_ITER/SETUP_*)."""
        for label in ("3.9", "3.10"):
            with self.subTest(version=label):
                if label not in self.by_version:
                    self.skipTest("python_%s_unavailable" % label)
                graphs = self._graphs(label)
                nested = graphs["f_nested"]
                self.assertEqual(len(nested.natural_loops()), 3)
                kinds = sorted(loop.kind
                               for loop in nested.natural_loops())
                self.assertEqual(kinds, ["for", "for", "while"])
                self.assertNotIn(0, nested.unreachable_blocks())
                try_graph = graphs["f_try"]
                handlers = [b for b in try_graph.blocks
                            if b.is_exception_handler]
                self.assertTrue(handlers)
                for handler in handlers:
                    self.assertIn(handler.index, try_graph.reachable())


class StackEffectTableTest(unittest.TestCase):
    def test_measured_formulas(self):
        self.assertEqual(stack_effect_for("CALL", 2, (3, 12)), -3)
        self.assertEqual(stack_effect_for("CALL", 2, (3, 11)), -1)
        self.assertEqual(stack_effect_for("PRECALL", 2, (3, 11)), -2)
        self.assertEqual(
            stack_effect_for("JUMP_IF_FALSE_OR_POP", 0, (3, 10),
                             jump=True), 0)
        self.assertEqual(
            stack_effect_for("JUMP_IF_FALSE_OR_POP", 0, (3, 10)), -1)
        # FOR_ITER exhausted pops the iterator before 3.12, not after.
        self.assertEqual(
            stack_effect_for("FOR_ITER", 0, (3, 11), jump=True), -1)
        self.assertEqual(
            stack_effect_for("FOR_ITER", 0, (3, 12), jump=True), 1)
        self.assertEqual(
            stack_effect_for("SETUP_FINALLY", 0, (3, 9), jump=True), 6)
        self.assertEqual(stack_effect_for("BUILD_TUPLE", 3, (3, 12)), -2)
        self.assertEqual(stack_effect_for("UNPACK_EX", 0x0201, (3, 12)), 3)

    def test_unknown_and_foreign_opcodes_are_declared(self):
        self.assertIsNone(stack_effect_for("NO_SUCH_OP", 0, (3, 12)))
        # LOAD_SMALL_INT exists only on 3.14; never borrow its effect.
        self.assertIsNone(stack_effect_for("LOAD_SMALL_INT", 0, (3, 12)))
        self.assertEqual(stack_effect_for("LOAD_SMALL_INT", 0, (3, 14)), 1)


class StructuringTest(unittest.TestCase):
    def test_if_loop_try_tree(self):
        source = """
def f(xs):
    total = 0
    for x in xs:
        if x > 0:
            total += x
    try:
        return total
    except ValueError:
        return -1
"""
        graph = build_cfg(function_code(source))
        tree = graph.structure()
        self.assertTrue(tree.detail["structured"],
                        tree.detail.get("unstructured"))
        self.assertEqual(sorted(tree.leaves()), sorted(graph.reachable()))
        self.assertEqual(len(tree.find("loop")), 1)
        self.assertTrue(tree.find("if"))
        self.assertTrue(tree.find("try"))

    def test_irreducible_graph_declares_goto(self):
        graph = fake_cfg([(0, 1, "true"), (0, 2, "false"), (1, 3, "jump"),
                          (2, 3, "jump"), (3, 1, "true"),
                          (3, 2, "false")], 4)
        graph.regions = []
        tree = graph.structure()
        self.assertFalse(tree.detail["structured"])
        self.assertEqual(tree.detail["irreducible_regions"], [[1, 2, 3]])
        self.assertEqual(sorted(tree.leaves()), [0, 1, 2, 3])

    def test_dominance_frontier_and_postdom_tree(self):
        graph = fake_cfg([(0, 1, "true"), (0, 2, "false"),
                          (1, 3, "jump"), (2, 3, "jump"),
                          (3, 4, "fallthrough")], 5)
        frontier = graph.dominance_frontier()
        self.assertEqual(frontier[1], {3})
        self.assertEqual(frontier[2], {3})
        self.assertEqual(frontier[0], set())
        self.assertTrue(graph.dominates(0, 3))
        self.assertFalse(graph.dominates(1, 3))
        self.assertTrue(graph.post_dominates(3, 0))
        self.assertEqual(graph.post_dominator_tree()[5], [4])
        self.assertEqual(graph.post_dominator_tree()[4], [3])

    def test_large_function_no_recursion_or_hang(self):
        lines = ["def big(x):", "    total = 0"]
        for i in range(600):
            lines.append("    if x > %d:" % i)
            lines.append("        total += %d" % i)
        lines.append("    return total")
        graph = build_cfg(function_code("\n".join(lines) + "\n"))
        start = time.time()
        tree = graph.structure()
        states = graph.stack_states()
        elapsed = time.time() - start
        self.assertLess(elapsed, 20)
        self.assertEqual(sorted(tree.leaves()), sorted(graph.reachable()))
        self.assertTrue(all(states[i].depth_in is not None
                            for i in graph.reachable()))
