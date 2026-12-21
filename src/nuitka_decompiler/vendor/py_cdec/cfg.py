"""Control-flow graph over CPython bytecode, version-aware for 3.9-3.14.

The graph is built from the same instruction stream the decompiler uses
(``main.get_instructions_for``), so it works on a real code object of the
running interpreter and on a ``CodeLike`` decoded from another version's
``.pyc``.  Everything here is pure standard library: no ``bytecode``
package, no NetworkX, no dot renderer, so the CFG core can never become
unusable because a dependency changed.

What it provides, in the order the decompiler needs it:

* basic blocks (leaders at entry, jump targets, the instruction after a
  jump/return, exception-region bounds and handler targets), each with
  classification ``flags`` (entry / exit / exception-handler /
  loop-header / merge / unreachable),
* successors and predecessors with typed edges (fallthrough,
  unconditional jump, conditional true/false, loop next/exhausted, and
  ``exception`` edges from ``co_exceptiontable`` on 3.11+ or from the
  ``SETUP_*`` handler instructions before that),
* dominator and post-dominator trees, immediate dominators, dominance
  frontiers, and ``dominates`` / ``post_dominates`` queries,
* natural loops (back edge + body) with nesting, exit edges and kind
  (``for`` / ``while`` / ``loop``), and irreducible regions detected when
  a strongly connected component of the *normal* (non-exception) graph
  has more than one entry,
* unreachable blocks and merge points,
* per-block stack-state propagation: entry/exit depth plus the min/max
  depth inside the block, where the depth is knowable (``None`` with a
  named reason where it is not, never a guess).  Branch edges use the
  taken/not-taken stack effect of the branch instruction, and exception
  edges seed the handler depth from the exception table (or, before
  3.11, from the depth at the ``SETUP_*`` instruction),
* a control-flow *structuring* interface (:meth:`ControlFlowGraph.structure`)
  returning a tree of ``StructuredNode`` regions (sequence / block / if /
  match / loop / try / irreducible / goto) that partitions the reachable
  blocks exactly once when the graph is reducible, and declares the
  unstructured edges instead of force-structuring them when it is not,
* plain-text and JSON-serialisable renderings for debugging and reports.

Version differences below were measured on real ``.pyc`` files compiled
by CPython 3.9.25 / 3.10.22 / 3.11.18 / 3.12.16 / 3.13.18 / 3.14.10
(see ``tools/cfg_samples.py`` and ``docs/reports/cfg-research.md``), not
assumed:

* 3.9 jump arguments are byte offsets; relative jumps
  (``JUMP_FORWARD``, ``FOR_ITER``, ``SETUP_*``) encode
  ``target = offset + 2 + arg``.
* 3.10 jump arguments count instructions; absolute targets are
  ``arg * 2`` and relative targets are ``offset + 2 + arg * 2``.  The
  cross-version decoder in ``main.py`` reports the raw scaled argument
  as ``argval`` for those relative jumps, so this module recomputes
  relative targets itself for 3.9/3.10 (correct for both the native
  ``dis`` stream and the decoder stream).
* 3.11+ jump ``argval`` is the absolute target offset (verified against
  native ``dis`` for every jump in the sample corpus: 0 mismatches),
  handlers come from ``co_exceptiontable``, and ``FOR_ITER``/``SEND``
  keep the iterator on the exhausted path until ``END_FOR``/``END_SEND``
  pops it (before 3.12 the exhausted path pops it immediately).
* Stack effects are embedded per version from each interpreter's own
  ``dis.stack_effect`` (see ``_STACK_EFFECT_TABLE``); an opcode with no
  measured effect for the requested version yields ``None`` (unknown),
  never a borrowed value from another version.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

__all__ = [
    "BasicBlock",
    "ControlFlowGraph",
    "Edge",
    "Loop",
    "StackState",
    "StructuredNode",
    "build_cfg",
    "jump_target",
    "stack_effect_for",
    "STACK_EFFECT_TABLE_VERSION",
    "SUPPORTED_VERSIONS",
]

SUPPORTED_VERSIONS = ((3, 9), (3, 10), (3, 11), (3, 12), (3, 13), (3, 14))

# ---------------------------------------------------------------------------
# Opcode classification
# ---------------------------------------------------------------------------

#: Conditional jumps: opname -> sense of the *taken* edge.  The
#: fallthrough edge gets the opposite sense.  ``JUMP_IF_NOT_EXC_MATCH``
#: is labelled by its taken meaning in ``Edge.detail["condition"]``.
CONDITIONAL_JUMPS = {
    "POP_JUMP_IF_FALSE": "false",
    "POP_JUMP_IF_TRUE": "true",
    "POP_JUMP_IF_NONE": "false",
    "POP_JUMP_IF_NOT_NONE": "true",
    "POP_JUMP_FORWARD_IF_FALSE": "false",
    "POP_JUMP_FORWARD_IF_TRUE": "true",
    "POP_JUMP_FORWARD_IF_NONE": "false",
    "POP_JUMP_FORWARD_IF_NOT_NONE": "true",
    "POP_JUMP_BACKWARD_IF_FALSE": "false",
    "POP_JUMP_BACKWARD_IF_TRUE": "true",
    "POP_JUMP_BACKWARD_IF_NONE": "false",
    "POP_JUMP_BACKWARD_IF_NOT_NONE": "true",
    "JUMP_IF_FALSE_OR_POP": "false",
    "JUMP_IF_TRUE_OR_POP": "true",
    "JUMP_IF_NOT_EXC_MATCH": "false",
}

UNCONDITIONAL_JUMPS = {
    "JUMP_FORWARD",
    "JUMP_BACKWARD",
    "JUMP_BACKWARD_NO_INTERRUPT",
    "JUMP_ABSOLUTE",
    "JUMP",
    "JUMP_NO_INTERRUPT",
}

#: Jumps whose taken edge means "iterator exhausted / send finished".
LOOP_JUMPS = {"FOR_ITER", "SEND"}

TERMINATORS = {
    "RETURN_VALUE",
    "RETURN_CONST",
    "RAISE_VARARGS",
    "RERAISE",
    "INTERPRETER_EXIT",
}

#: Handler setup used before 3.11 (and kept as a fallback afterwards).
SETUP_HANDLERS = {
    "SETUP_FINALLY",
    "SETUP_WITH",
    "SETUP_ASYNC_WITH",
    "SETUP_CLEANUP",
    "SETUP_EXCEPT",
}

#: Relative forward jumps on 3.9/3.10 (target = offset + 2 + arg*scale).
_RELATIVE_JUMPS_39_310 = {
    "JUMP_FORWARD", "FOR_ITER",
    "SETUP_FINALLY", "SETUP_WITH", "SETUP_ASYNC_WITH",
    "SETUP_CLEANUP", "SETUP_EXCEPT",
}

_MATCH_OPS = {"MATCH_SEQUENCE", "MATCH_MAPPING", "MATCH_CLASS", "MATCH_KEYS"}

# Edge kinds that are ordinary (non-exception) control flow.
_NORMAL_KINDS = frozenset({
    "fallthrough", "jump", "true", "false", "next", "exhausted",
})


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Edge:
    """One control-flow edge.

    ``kind`` is one of ``fallthrough``, ``jump``, ``true``, ``false``,
    ``next`` (loop body), ``exhausted`` (loop exit), ``exception`` or
    ``exit`` (to the virtual exit node used for post-dominators).

    ``detail`` carries, where known: ``condition`` (the branch opcode),
    ``depth``/``lasti``/``handler_depth`` for exception edges,
    ``setup_offset`` for pre-3.11 handler edges, and ``stack_delta``
    (the net stack change along this edge relative to the source
    block's entry depth; ``None`` when unknowable).
    """

    source: int
    target: int
    kind: str
    detail: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_exception(self) -> bool:
        return self.kind == "exception"

    def describe(self) -> str:
        return "%d -> %d (%s)" % (self.source, self.target, self.kind)


@dataclass
class BasicBlock:
    index: int
    start: int
    end: int
    instructions: List[Any] = field(default_factory=list)
    successors: List[Edge] = field(default_factory=list)
    predecessors: List[Edge] = field(default_factory=list)
    #: True for the block containing offset 0.
    is_entry: bool = False
    #: True when the block ends in a return/raise terminator.
    is_exit: bool = False
    #: True when an exception region targets this block.
    is_exception_handler: bool = False
    #: Classification flags: entry/exit/exception-handler/loop-header/
    #: merge/unreachable (filled in once the graph is analysed).
    flags: Set[str] = field(default_factory=set)
    #: Number of natural loops containing this block.
    loop_depth: int = 0

    @property
    def last(self) -> Any:
        """Last real instruction (trailing CACHE entries skipped)."""
        for instr in reversed(self.instructions):
            if getattr(instr, "opname", "") != "CACHE":
                return instr
        return self.instructions[-1] if self.instructions else None

    @property
    def first(self) -> Any:
        for instr in self.instructions:
            if getattr(instr, "opname", "") != "CACHE":
                return instr
        return self.instructions[0] if self.instructions else None

    def opnames(self) -> List[str]:
        return [getattr(i, "opname", "?") for i in self.instructions]

    def describe(self) -> str:
        head = getattr(self.first, "opname", "?")
        tail = getattr(self.last, "opname", "?")
        return "block %d [%d..%d] %d insns (%s .. %s)" % (
            self.index, self.start, self.end, len(self.instructions),
            head, tail)


@dataclass
class Loop:
    header: int
    body: Set[int]
    backedges: List[Tuple[int, int]] = field(default_factory=list)
    parent: Optional["Loop"] = None
    children: List["Loop"] = field(default_factory=list)
    #: ``for`` (FOR_ITER header), ``while`` (conditional header) or
    #: ``loop`` when the header shape does not prove either.
    kind: str = "loop"
    #: Normal edges leaving the loop body: (source, target, kind).
    exit_edges: List[Tuple[int, int, str]] = field(default_factory=list)
    #: Normal edges entering the header from outside the body.
    entry_edges: List[Tuple[int, int, str]] = field(default_factory=list)

    @property
    def size(self) -> int:
        return len(self.body)

    @property
    def exits(self) -> List[int]:
        return sorted({target for _, target, _ in self.exit_edges})

    @property
    def depth(self) -> int:
        depth = 0
        node = self.parent
        while node is not None:
            depth += 1
            node = node.parent
        return depth

    def describe(self) -> str:
        return "loop header=%d kind=%s body=%s exits=%s" % (
            self.header, self.kind, sorted(self.body), self.exits)


@dataclass(frozen=True)
class StackState:
    """Stack depth at a block boundary; ``None`` means unknowable.

    ``depth_in``/``depth_out`` are absolute depths on entry/exit;
    ``min_depth``/``max_depth`` are the extremes reached inside the
    block (absolute when ``depth_in`` is known).  ``reason`` names why
    a depth is unknown (``unknown_opcode:<op>``, ``conflicting_depths``,
    ``unreachable``, ``handler_depth_unknown`` ...), empty when known.
    """

    depth_in: Optional[int]
    depth_out: Optional[int]
    min_depth: Optional[int] = None
    max_depth: Optional[int] = None
    reason: str = ""


@dataclass
class StructuredNode:
    """One region of the structured control-flow tree.

    ``kind`` is ``sequence``, ``block``, ``if``, ``match``, ``loop``,
    ``try``, ``irreducible`` or ``goto``.  ``blocks`` is every block the
    region covers; leaf ``block`` nodes cover exactly one.  For ``if`` /
    ``match``: ``header`` is the condition block, ``children`` are
    ``[true_branch, false_branch]`` (either may be an empty sequence)
    and ``merge`` is the block where the branches reunite (``None`` at
    function exit).  For ``loop``: ``header`` is the loop header,
    ``children`` is ``[body]``, ``exits`` are the loop exit blocks and
    ``detail["loop_kind"]`` is ``for``/``while``/``loop``.  For
    ``try``: ``children`` is ``[body, handler]`` and ``handler`` is the
    handler block.  ``irreducible``/``goto`` nodes declare edges that
    could not be structured (``detail["edges"]``) instead of hiding
    them; a tree containing them has ``detail["structured"] == False``
    on the root.
    """

    kind: str
    blocks: Set[int] = field(default_factory=set)
    header: Optional[int] = None
    children: List["StructuredNode"] = field(default_factory=list)
    merge: Optional[int] = None
    handler: Optional[int] = None
    exits: List[int] = field(default_factory=list)
    detail: Dict[str, Any] = field(default_factory=dict)

    def leaves(self) -> List[int]:
        """Block indices covered by leaf nodes, in tree order."""
        if self.kind == "block":
            return sorted(self.blocks)
        result: List[int] = []
        if self.kind in ("if", "match") and self.header is not None:
            result.append(self.header)
        for child in self.children:
            result.extend(child.leaves())
        return result

    def find(self, kind: str) -> List["StructuredNode"]:
        found = [self] if self.kind == kind else []
        for child in self.children:
            found.extend(child.find(kind))
        return found

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "blocks": sorted(self.blocks),
            "header": self.header,
            "merge": self.merge,
            "handler": self.handler,
            "exits": list(self.exits),
            "detail": {k: v for k, v in self.detail.items()
                       if isinstance(v, (str, int, float, bool, list,
                                         dict, type(None)))},
            "children": [child.to_dict() for child in self.children],
        }

    def describe(self, indent: int = 0) -> str:
        lines = ["%s%s blocks=%s%s" % (
            "  " * indent, self.kind, sorted(self.blocks),
            (" header=%d" % self.header) if self.header is not None else "")]
        for child in self.children:
            lines.append(child.describe(indent + 1))
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Stack effects (measured per version from dis.stack_effect)
# ---------------------------------------------------------------------------

#: The stack-effect table below is embedded per version; this constant
#: is kept for callers that recorded it.  It now names the newest
#: measured version rather than the only one.
STACK_EFFECT_TABLE_VERSION = (3, 14)

# Arg-independent effects as "OPNAME:fallthrough,taken" pairs, generated
# by running dis.stack_effect(opcode, arg, jump=...) for arg in
# (0, 1, 2, 3, 5) under CPython 3.9.25 / 3.10.22 / 3.11.18 / 3.12.16 /
# 3.13.18 / 3.14.10 and keeping the opcodes whose effect does not depend
# on the argument.  Arg-dependent opcodes are formulas in
# stack_effect_for(), each verified against the same measurements.
_STACK_EFFECT_TABLE = {
    (3, 9): 'BEFORE_ASYNC_WITH:1,1 BINARY_ADD:-1,-1 BINARY_AND:-1,-1 BINARY_FLOOR_DIVIDE:-1,-1 BINARY_LSHIFT:-1,-1 BINARY_MATRIX_MULTIPLY:-1,-1 BINARY_MODULO:-1,-1 BINARY_MULTIPLY:-1,-1 BINARY_OR:-1,-1 BINARY_POWER:-1,-1 BINARY_RSHIFT:-1,-1 BINARY_SUBSCR:-1,-1 BINARY_SUBTRACT:-1,-1 BINARY_TRUE_DIVIDE:-1,-1 BINARY_XOR:-1,-1 COMPARE_OP:-1,-1 CONTAINS_OP:-1,-1 DELETE_ATTR:-1,-1 DELETE_DEREF:0,0 DELETE_FAST:0,0 DELETE_GLOBAL:0,0 DELETE_NAME:0,0 DELETE_SUBSCR:-2,-2 DICT_MERGE:-1,-1 DICT_UPDATE:-1,-1 DUP_TOP:1,1 DUP_TOP_TWO:2,2 END_ASYNC_FOR:-7,-7 EXTENDED_ARG:0,0 FOR_ITER:1,-1 GET_AITER:0,0 GET_ANEXT:1,1 GET_AWAITABLE:0,0 GET_ITER:0,0 GET_YIELD_FROM_ITER:0,0 IMPORT_FROM:1,1 IMPORT_NAME:-1,-1 IMPORT_STAR:-1,-1 INPLACE_ADD:-1,-1 INPLACE_AND:-1,-1 INPLACE_FLOOR_DIVIDE:-1,-1 INPLACE_LSHIFT:-1,-1 INPLACE_MATRIX_MULTIPLY:-1,-1 INPLACE_MODULO:-1,-1 INPLACE_MULTIPLY:-1,-1 INPLACE_OR:-1,-1 INPLACE_POWER:-1,-1 INPLACE_RSHIFT:-1,-1 INPLACE_SUBTRACT:-1,-1 INPLACE_TRUE_DIVIDE:-1,-1 INPLACE_XOR:-1,-1 IS_OP:-1,-1 JUMP_ABSOLUTE:0,0 JUMP_FORWARD:0,0 JUMP_IF_FALSE_OR_POP:-1,0 JUMP_IF_NOT_EXC_MATCH:-2,-2 JUMP_IF_TRUE_OR_POP:-1,0 LIST_APPEND:-1,-1 LIST_EXTEND:-1,-1 LIST_TO_TUPLE:0,0 LOAD_ASSERTION_ERROR:1,1 LOAD_ATTR:0,0 LOAD_BUILD_CLASS:1,1 LOAD_CLASSDEREF:1,1 LOAD_CLOSURE:1,1 LOAD_CONST:1,1 LOAD_DEREF:1,1 LOAD_FAST:1,1 LOAD_GLOBAL:1,1 LOAD_METHOD:1,1 LOAD_NAME:1,1 MAP_ADD:-2,-2 NOP:0,0 POP_BLOCK:0,0 POP_EXCEPT:-3,-3 POP_JUMP_IF_FALSE:-1,-1 POP_JUMP_IF_TRUE:-1,-1 POP_TOP:-1,-1 PRINT_EXPR:-1,-1 RERAISE:-3,-3 RETURN_VALUE:-1,-1 ROT_FOUR:0,0 ROT_THREE:0,0 ROT_TWO:0,0 SETUP_ANNOTATIONS:0,0 SETUP_ASYNC_WITH:0,5 SETUP_FINALLY:0,6 SETUP_WITH:1,6 SET_ADD:-1,-1 SET_UPDATE:-1,-1 STORE_ATTR:-2,-2 STORE_DEREF:-1,-1 STORE_FAST:-1,-1 STORE_GLOBAL:-1,-1 STORE_NAME:-1,-1 STORE_SUBSCR:-3,-3 UNARY_INVERT:0,0 UNARY_NEGATIVE:0,0 UNARY_NOT:0,0 UNARY_POSITIVE:0,0 WITH_EXCEPT_START:1,1 YIELD_FROM:-1,-1 YIELD_VALUE:0,0',
    (3, 10): 'BEFORE_ASYNC_WITH:1,1 BINARY_ADD:-1,-1 BINARY_AND:-1,-1 BINARY_FLOOR_DIVIDE:-1,-1 BINARY_LSHIFT:-1,-1 BINARY_MATRIX_MULTIPLY:-1,-1 BINARY_MODULO:-1,-1 BINARY_MULTIPLY:-1,-1 BINARY_OR:-1,-1 BINARY_POWER:-1,-1 BINARY_RSHIFT:-1,-1 BINARY_SUBSCR:-1,-1 BINARY_SUBTRACT:-1,-1 BINARY_TRUE_DIVIDE:-1,-1 BINARY_XOR:-1,-1 COMPARE_OP:-1,-1 CONTAINS_OP:-1,-1 COPY_DICT_WITHOUT_KEYS:0,0 DELETE_ATTR:-1,-1 DELETE_DEREF:0,0 DELETE_FAST:0,0 DELETE_GLOBAL:0,0 DELETE_NAME:0,0 DELETE_SUBSCR:-2,-2 DICT_MERGE:-1,-1 DICT_UPDATE:-1,-1 DUP_TOP:1,1 DUP_TOP_TWO:2,2 END_ASYNC_FOR:-7,-7 EXTENDED_ARG:0,0 FOR_ITER:1,-1 GEN_START:-1,-1 GET_AITER:0,0 GET_ANEXT:1,1 GET_AWAITABLE:0,0 GET_ITER:0,0 GET_LEN:1,1 GET_YIELD_FROM_ITER:0,0 IMPORT_FROM:1,1 IMPORT_NAME:-1,-1 IMPORT_STAR:-1,-1 INPLACE_ADD:-1,-1 INPLACE_AND:-1,-1 INPLACE_FLOOR_DIVIDE:-1,-1 INPLACE_LSHIFT:-1,-1 INPLACE_MATRIX_MULTIPLY:-1,-1 INPLACE_MODULO:-1,-1 INPLACE_MULTIPLY:-1,-1 INPLACE_OR:-1,-1 INPLACE_POWER:-1,-1 INPLACE_RSHIFT:-1,-1 INPLACE_SUBTRACT:-1,-1 INPLACE_TRUE_DIVIDE:-1,-1 INPLACE_XOR:-1,-1 IS_OP:-1,-1 JUMP_ABSOLUTE:0,0 JUMP_FORWARD:0,0 JUMP_IF_FALSE_OR_POP:-1,0 JUMP_IF_NOT_EXC_MATCH:-2,-2 JUMP_IF_TRUE_OR_POP:-1,0 LIST_APPEND:-1,-1 LIST_EXTEND:-1,-1 LIST_TO_TUPLE:0,0 LOAD_ASSERTION_ERROR:1,1 LOAD_ATTR:0,0 LOAD_BUILD_CLASS:1,1 LOAD_CLASSDEREF:1,1 LOAD_CLOSURE:1,1 LOAD_CONST:1,1 LOAD_DEREF:1,1 LOAD_FAST:1,1 LOAD_GLOBAL:1,1 LOAD_METHOD:1,1 LOAD_NAME:1,1 MAP_ADD:-2,-2 MATCH_CLASS:-1,-1 MATCH_KEYS:2,2 MATCH_MAPPING:1,1 MATCH_SEQUENCE:1,1 NOP:0,0 POP_BLOCK:0,0 POP_EXCEPT:-3,-3 POP_JUMP_IF_FALSE:-1,-1 POP_JUMP_IF_TRUE:-1,-1 POP_TOP:-1,-1 PRINT_EXPR:-1,-1 RERAISE:-3,-3 RETURN_VALUE:-1,-1 ROT_FOUR:0,0 ROT_N:0,0 ROT_THREE:0,0 ROT_TWO:0,0 SETUP_ANNOTATIONS:0,0 SETUP_ASYNC_WITH:0,5 SETUP_FINALLY:0,6 SETUP_WITH:1,6 SET_ADD:-1,-1 SET_UPDATE:-1,-1 STORE_ATTR:-2,-2 STORE_DEREF:-1,-1 STORE_FAST:-1,-1 STORE_GLOBAL:-1,-1 STORE_NAME:-1,-1 STORE_SUBSCR:-3,-3 UNARY_INVERT:0,0 UNARY_NEGATIVE:0,0 UNARY_NOT:0,0 UNARY_POSITIVE:0,0 WITH_EXCEPT_START:1,1 YIELD_FROM:-1,-1 YIELD_VALUE:0,0',
    (3, 11): 'ASYNC_GEN_WRAP:0,0 BEFORE_ASYNC_WITH:1,1 BEFORE_WITH:1,1 BINARY_OP:-1,-1 BINARY_SUBSCR:-1,-1 CACHE:0,0 CALL:-1,-1 CHECK_EG_MATCH:0,0 CHECK_EXC_MATCH:0,0 COMPARE_OP:-1,-1 CONTAINS_OP:-1,-1 COPY:1,1 COPY_FREE_VARS:0,0 DELETE_ATTR:-1,-1 DELETE_DEREF:0,0 DELETE_FAST:0,0 DELETE_GLOBAL:0,0 DELETE_NAME:0,0 DELETE_SUBSCR:-2,-2 DICT_MERGE:-1,-1 DICT_UPDATE:-1,-1 END_ASYNC_FOR:-2,-2 EXTENDED_ARG:0,0 FOR_ITER:1,-1 GET_AITER:0,0 GET_ANEXT:1,1 GET_AWAITABLE:0,0 GET_ITER:0,0 GET_LEN:1,1 GET_YIELD_FROM_ITER:0,0 IMPORT_FROM:1,1 IMPORT_NAME:-1,-1 IMPORT_STAR:-1,-1 IS_OP:-1,-1 JUMP_BACKWARD:0,0 JUMP_BACKWARD_NO_INTERRUPT:0,0 JUMP_FORWARD:0,0 JUMP_IF_FALSE_OR_POP:-1,0 JUMP_IF_TRUE_OR_POP:-1,0 KW_NAMES:0,0 LIST_APPEND:-1,-1 LIST_EXTEND:-1,-1 LIST_TO_TUPLE:0,0 LOAD_ASSERTION_ERROR:1,1 LOAD_ATTR:0,0 LOAD_BUILD_CLASS:1,1 LOAD_CLASSDEREF:1,1 LOAD_CLOSURE:1,1 LOAD_CONST:1,1 LOAD_DEREF:1,1 LOAD_FAST:1,1 LOAD_METHOD:1,1 LOAD_NAME:1,1 MAKE_CELL:0,0 MAP_ADD:-2,-2 MATCH_CLASS:-2,-2 MATCH_KEYS:1,1 MATCH_MAPPING:1,1 MATCH_SEQUENCE:1,1 NOP:0,0 POP_EXCEPT:-1,-1 POP_JUMP_BACKWARD_IF_FALSE:-1,-1 POP_JUMP_BACKWARD_IF_NONE:-1,-1 POP_JUMP_BACKWARD_IF_NOT_NONE:-1,-1 POP_JUMP_BACKWARD_IF_TRUE:-1,-1 POP_JUMP_FORWARD_IF_FALSE:-1,-1 POP_JUMP_FORWARD_IF_NONE:-1,-1 POP_JUMP_FORWARD_IF_NOT_NONE:-1,-1 POP_JUMP_FORWARD_IF_TRUE:-1,-1 POP_TOP:-1,-1 PREP_RERAISE_STAR:-1,-1 PRINT_EXPR:-1,-1 PUSH_EXC_INFO:1,1 PUSH_NULL:1,1 RERAISE:-1,-1 RESUME:0,0 RETURN_GENERATOR:0,0 RETURN_VALUE:-1,-1 SEND:0,-1 SETUP_ANNOTATIONS:0,0 SET_ADD:-1,-1 SET_UPDATE:-1,-1 STORE_ATTR:-2,-2 STORE_DEREF:-1,-1 STORE_FAST:-1,-1 STORE_GLOBAL:-1,-1 STORE_NAME:-1,-1 STORE_SUBSCR:-3,-3 SWAP:0,0 UNARY_INVERT:0,0 UNARY_NEGATIVE:0,0 UNARY_NOT:0,0 UNARY_POSITIVE:0,0 WITH_EXCEPT_START:1,1 YIELD_VALUE:0,0',
    (3, 12): 'BEFORE_ASYNC_WITH:1,1 BEFORE_WITH:1,1 BINARY_OP:-1,-1 BINARY_SLICE:-2,-2 BINARY_SUBSCR:-1,-1 CACHE:0,0 CALL_INTRINSIC_1:0,0 CALL_INTRINSIC_2:-1,-1 CHECK_EG_MATCH:0,0 CHECK_EXC_MATCH:0,0 CLEANUP_THROW:-1,-1 COMPARE_OP:-1,-1 CONTAINS_OP:-1,-1 COPY:1,1 COPY_FREE_VARS:0,0 DELETE_ATTR:-1,-1 DELETE_DEREF:0,0 DELETE_FAST:0,0 DELETE_GLOBAL:0,0 DELETE_NAME:0,0 DELETE_SUBSCR:-2,-2 DICT_MERGE:-1,-1 DICT_UPDATE:-1,-1 END_ASYNC_FOR:-2,-2 END_FOR:-2,-2 END_SEND:-1,-1 EXTENDED_ARG:0,0 FOR_ITER:1,1 GET_AITER:0,0 GET_ANEXT:1,1 GET_AWAITABLE:0,0 GET_ITER:0,0 GET_LEN:1,1 GET_YIELD_FROM_ITER:0,0 IMPORT_FROM:1,1 IMPORT_NAME:-1,-1 INSTRUMENTED_CALL:0,0 INSTRUMENTED_CALL_FUNCTION_EX:0,0 INSTRUMENTED_END_FOR:-2,-2 INSTRUMENTED_END_SEND:-1,-1 INSTRUMENTED_FOR_ITER:0,0 INSTRUMENTED_INSTRUCTION:0,0 INSTRUMENTED_JUMP_BACKWARD:0,0 INSTRUMENTED_JUMP_FORWARD:0,0 INSTRUMENTED_POP_JUMP_IF_FALSE:0,0 INSTRUMENTED_POP_JUMP_IF_NONE:0,0 INSTRUMENTED_POP_JUMP_IF_NOT_NONE:0,0 INSTRUMENTED_POP_JUMP_IF_TRUE:0,0 INSTRUMENTED_RESUME:0,0 INSTRUMENTED_RETURN_CONST:0,0 INSTRUMENTED_RETURN_VALUE:-1,-1 INSTRUMENTED_YIELD_VALUE:0,0 INTERPRETER_EXIT:-1,-1 IS_OP:-1,-1 JUMP:0,0 JUMP_BACKWARD:0,0 JUMP_BACKWARD_NO_INTERRUPT:0,0 JUMP_FORWARD:0,0 JUMP_NO_INTERRUPT:0,0 KW_NAMES:0,0 LIST_APPEND:-1,-1 LIST_EXTEND:-1,-1 LOAD_ASSERTION_ERROR:1,1 LOAD_BUILD_CLASS:1,1 LOAD_CLOSURE:1,1 LOAD_CONST:1,1 LOAD_DEREF:1,1 LOAD_FAST:1,1 LOAD_FAST_AND_CLEAR:1,1 LOAD_FAST_CHECK:1,1 LOAD_FROM_DICT_OR_DEREF:0,0 LOAD_FROM_DICT_OR_GLOBALS:0,0 LOAD_LOCALS:1,1 LOAD_METHOD:1,1 LOAD_NAME:1,1 LOAD_SUPER_METHOD:-1,-1 LOAD_ZERO_SUPER_ATTR:-1,-1 LOAD_ZERO_SUPER_METHOD:-1,-1 MAKE_CELL:0,0 MAP_ADD:-2,-2 MATCH_CLASS:-2,-2 MATCH_KEYS:1,1 MATCH_MAPPING:1,1 MATCH_SEQUENCE:1,1 NOP:0,0 POP_BLOCK:0,0 POP_EXCEPT:-1,-1 POP_JUMP_IF_FALSE:-1,-1 POP_JUMP_IF_NONE:-1,-1 POP_JUMP_IF_NOT_NONE:-1,-1 POP_JUMP_IF_TRUE:-1,-1 POP_TOP:-1,-1 PUSH_EXC_INFO:1,1 PUSH_NULL:1,1 RERAISE:-1,-1 RESERVED:0,0 RESUME:0,0 RETURN_CONST:0,0 RETURN_GENERATOR:0,0 RETURN_VALUE:-1,-1 SEND:0,0 SETUP_ANNOTATIONS:0,0 SETUP_CLEANUP:0,2 SETUP_FINALLY:0,1 SETUP_WITH:0,1 SET_ADD:-1,-1 SET_UPDATE:-1,-1 STORE_ATTR:-2,-2 STORE_DEREF:-1,-1 STORE_FAST:-1,-1 STORE_FAST_MAYBE_NULL:-1,-1 STORE_GLOBAL:-1,-1 STORE_NAME:-1,-1 STORE_SLICE:-4,-4 STORE_SUBSCR:-3,-3 SWAP:0,0 UNARY_INVERT:0,0 UNARY_NEGATIVE:0,0 UNARY_NOT:0,0 WITH_EXCEPT_START:1,1 YIELD_VALUE:0,0',
    (3, 13): 'BEFORE_ASYNC_WITH:1,1 BEFORE_WITH:1,1 BINARY_OP:-1,-1 BINARY_SLICE:-2,-2 BINARY_SUBSCR:-1,-1 CACHE:0,0 CALL_INTRINSIC_1:0,0 CALL_INTRINSIC_2:-1,-1 CHECK_EG_MATCH:0,0 CHECK_EXC_MATCH:0,0 CLEANUP_THROW:-1,-1 COMPARE_OP:-1,-1 CONTAINS_OP:-1,-1 CONVERT_VALUE:0,0 COPY:1,1 COPY_FREE_VARS:0,0 DELETE_ATTR:-1,-1 DELETE_DEREF:0,0 DELETE_FAST:0,0 DELETE_GLOBAL:0,0 DELETE_NAME:0,0 DELETE_SUBSCR:-2,-2 DICT_MERGE:-1,-1 DICT_UPDATE:-1,-1 END_ASYNC_FOR:-2,-2 END_FOR:-1,-1 END_SEND:-1,-1 ENTER_EXECUTOR:0,0 EXIT_INIT_CHECK:-1,-1 EXTENDED_ARG:0,0 FORMAT_SIMPLE:0,0 FORMAT_WITH_SPEC:-1,-1 FOR_ITER:1,1 GET_AITER:0,0 GET_ANEXT:1,1 GET_AWAITABLE:0,0 GET_ITER:0,0 GET_LEN:1,1 GET_YIELD_FROM_ITER:0,0 IMPORT_FROM:1,1 IMPORT_NAME:-1,-1 INSTRUMENTED_CALL:0,0 INSTRUMENTED_CALL_FUNCTION_EX:0,0 INSTRUMENTED_CALL_KW:0,0 INSTRUMENTED_END_FOR:-1,-1 INSTRUMENTED_END_SEND:-1,-1 INSTRUMENTED_FOR_ITER:0,0 INSTRUMENTED_INSTRUCTION:0,0 INSTRUMENTED_JUMP_BACKWARD:0,0 INSTRUMENTED_JUMP_FORWARD:0,0 INSTRUMENTED_POP_JUMP_IF_FALSE:0,0 INSTRUMENTED_POP_JUMP_IF_NONE:0,0 INSTRUMENTED_POP_JUMP_IF_NOT_NONE:0,0 INSTRUMENTED_POP_JUMP_IF_TRUE:0,0 INSTRUMENTED_RESUME:0,0 INSTRUMENTED_RETURN_CONST:0,0 INSTRUMENTED_RETURN_VALUE:-1,-1 INSTRUMENTED_YIELD_VALUE:0,0 INTERPRETER_EXIT:-1,-1 IS_OP:-1,-1 JUMP:0,0 JUMP_BACKWARD:0,0 JUMP_BACKWARD_NO_INTERRUPT:0,0 JUMP_FORWARD:0,0 JUMP_NO_INTERRUPT:0,0 LIST_APPEND:-1,-1 LIST_EXTEND:-1,-1 LOAD_ASSERTION_ERROR:1,1 LOAD_BUILD_CLASS:1,1 LOAD_CLOSURE:1,1 LOAD_CONST:1,1 LOAD_DEREF:1,1 LOAD_FAST:1,1 LOAD_FAST_AND_CLEAR:1,1 LOAD_FAST_CHECK:1,1 LOAD_FAST_LOAD_FAST:2,2 LOAD_FROM_DICT_OR_DEREF:0,0 LOAD_FROM_DICT_OR_GLOBALS:0,0 LOAD_LOCALS:1,1 LOAD_METHOD:1,1 LOAD_NAME:1,1 LOAD_SUPER_METHOD:-1,-1 LOAD_ZERO_SUPER_ATTR:-1,-1 LOAD_ZERO_SUPER_METHOD:-1,-1 MAKE_CELL:0,0 MAKE_FUNCTION:0,0 MAP_ADD:-2,-2 MATCH_CLASS:-2,-2 MATCH_KEYS:1,1 MATCH_MAPPING:1,1 MATCH_SEQUENCE:1,1 NOP:0,0 POP_BLOCK:0,0 POP_EXCEPT:-1,-1 POP_JUMP_IF_FALSE:-1,-1 POP_JUMP_IF_NONE:-1,-1 POP_JUMP_IF_NOT_NONE:-1,-1 POP_JUMP_IF_TRUE:-1,-1 POP_TOP:-1,-1 PUSH_EXC_INFO:1,1 PUSH_NULL:1,1 RERAISE:-1,-1 RESERVED:0,0 RESUME:0,0 RETURN_CONST:0,0 RETURN_GENERATOR:1,1 RETURN_VALUE:-1,-1 SEND:0,0 SETUP_ANNOTATIONS:0,0 SETUP_CLEANUP:0,2 SETUP_FINALLY:0,1 SETUP_WITH:0,1 SET_ADD:-1,-1 SET_FUNCTION_ATTRIBUTE:-1,-1 SET_UPDATE:-1,-1 STORE_ATTR:-2,-2 STORE_DEREF:-1,-1 STORE_FAST:-1,-1 STORE_FAST_LOAD_FAST:0,0 STORE_FAST_MAYBE_NULL:-1,-1 STORE_FAST_STORE_FAST:-2,-2 STORE_GLOBAL:-1,-1 STORE_NAME:-1,-1 STORE_SLICE:-4,-4 STORE_SUBSCR:-3,-3 SWAP:0,0 TO_BOOL:0,0 UNARY_INVERT:0,0 UNARY_NEGATIVE:0,0 UNARY_NOT:0,0 WITH_EXCEPT_START:1,1 YIELD_VALUE:0,0',
    (3, 14): 'ANNOTATIONS_PLACEHOLDER:0,0 BINARY_OP:-1,-1 BINARY_SLICE:-2,-2 BUILD_TEMPLATE:-1,-1 CACHE:0,0 CALL_FUNCTION_EX:-3,-3 CALL_INTRINSIC_1:0,0 CALL_INTRINSIC_2:-1,-1 CHECK_EG_MATCH:0,0 CHECK_EXC_MATCH:0,0 CLEANUP_THROW:-1,-1 COMPARE_OP:-1,-1 CONTAINS_OP:-1,-1 CONVERT_VALUE:0,0 COPY:1,1 COPY_FREE_VARS:0,0 DELETE_ATTR:-1,-1 DELETE_DEREF:0,0 DELETE_FAST:0,0 DELETE_GLOBAL:0,0 DELETE_NAME:0,0 DELETE_SUBSCR:-2,-2 DICT_MERGE:-1,-1 DICT_UPDATE:-1,-1 END_ASYNC_FOR:-2,-2 END_FOR:-1,-1 END_SEND:-1,-1 ENTER_EXECUTOR:0,0 EXIT_INIT_CHECK:-1,-1 EXTENDED_ARG:0,0 FORMAT_SIMPLE:0,0 FORMAT_WITH_SPEC:-1,-1 FOR_ITER:1,1 GET_AITER:0,0 GET_ANEXT:1,1 GET_AWAITABLE:0,0 GET_ITER:0,0 GET_LEN:1,1 GET_YIELD_FROM_ITER:0,0 IMPORT_FROM:1,1 IMPORT_NAME:-1,-1 INSTRUMENTED_CALL_FUNCTION_EX:-3,-3 INSTRUMENTED_END_ASYNC_FOR:-2,-2 INSTRUMENTED_END_FOR:-1,-1 INSTRUMENTED_END_SEND:-1,-1 INSTRUMENTED_FOR_ITER:1,1 INSTRUMENTED_INSTRUCTION:0,0 INSTRUMENTED_JUMP_BACKWARD:0,0 INSTRUMENTED_JUMP_FORWARD:0,0 INSTRUMENTED_LINE:0,0 INSTRUMENTED_NOT_TAKEN:0,0 INSTRUMENTED_POP_ITER:-1,-1 INSTRUMENTED_POP_JUMP_IF_FALSE:-1,-1 INSTRUMENTED_POP_JUMP_IF_NONE:-1,-1 INSTRUMENTED_POP_JUMP_IF_NOT_NONE:-1,-1 INSTRUMENTED_POP_JUMP_IF_TRUE:-1,-1 INSTRUMENTED_RESUME:0,0 INSTRUMENTED_RETURN_VALUE:0,0 INSTRUMENTED_YIELD_VALUE:0,0 INTERPRETER_EXIT:-1,-1 IS_OP:-1,-1 JUMP:0,0 JUMP_BACKWARD:0,0 JUMP_BACKWARD_NO_INTERRUPT:0,0 JUMP_FORWARD:0,0 JUMP_IF_FALSE:0,0 JUMP_IF_TRUE:0,0 JUMP_NO_INTERRUPT:0,0 LIST_APPEND:-1,-1 LIST_EXTEND:-1,-1 LOAD_BUILD_CLASS:1,1 LOAD_CLOSURE:1,1 LOAD_COMMON_CONSTANT:1,1 LOAD_CONST:1,1 LOAD_DEREF:1,1 LOAD_FAST:1,1 LOAD_FAST_AND_CLEAR:1,1 LOAD_FAST_BORROW:1,1 LOAD_FAST_BORROW_LOAD_FAST_BORROW:2,2 LOAD_FAST_CHECK:1,1 LOAD_FAST_LOAD_FAST:2,2 LOAD_FROM_DICT_OR_DEREF:0,0 LOAD_FROM_DICT_OR_GLOBALS:0,0 LOAD_LOCALS:1,1 LOAD_NAME:1,1 LOAD_SMALL_INT:1,1 LOAD_SPECIAL:1,1 MAKE_CELL:0,0 MAKE_FUNCTION:0,0 MAP_ADD:-2,-2 MATCH_CLASS:-2,-2 MATCH_KEYS:1,1 MATCH_MAPPING:1,1 MATCH_SEQUENCE:1,1 NOP:0,0 NOT_TAKEN:0,0 POP_BLOCK:0,0 POP_EXCEPT:-1,-1 POP_ITER:-1,-1 POP_JUMP_IF_FALSE:-1,-1 POP_JUMP_IF_NONE:-1,-1 POP_JUMP_IF_NOT_NONE:-1,-1 POP_JUMP_IF_TRUE:-1,-1 POP_TOP:-1,-1 PUSH_EXC_INFO:1,1 PUSH_NULL:1,1 RERAISE:-1,-1 RESERVED:0,0 RESUME:0,0 RETURN_GENERATOR:1,1 RETURN_VALUE:0,0 SEND:0,0 SETUP_ANNOTATIONS:0,0 SETUP_CLEANUP:0,2 SETUP_FINALLY:0,1 SETUP_WITH:0,1 SET_ADD:-1,-1 SET_FUNCTION_ATTRIBUTE:-1,-1 SET_UPDATE:-1,-1 STORE_ATTR:-2,-2 STORE_DEREF:-1,-1 STORE_FAST:-1,-1 STORE_FAST_LOAD_FAST:0,0 STORE_FAST_MAYBE_NULL:-1,-1 STORE_FAST_STORE_FAST:-2,-2 STORE_GLOBAL:-1,-1 STORE_NAME:-1,-1 STORE_SLICE:-4,-4 STORE_SUBSCR:-3,-3 SWAP:0,0 TO_BOOL:0,0 UNARY_INVERT:0,0 UNARY_NEGATIVE:0,0 UNARY_NOT:0,0 WITH_EXCEPT_START:1,1 YIELD_VALUE:0,0',
}

_STACK_EFFECT_CACHE: Dict[Tuple[int, int], Dict[str, Tuple[int, int]]] = {}


def _stack_table(version: Tuple[int, int]) -> Dict[str, Tuple[int, int]]:
    if version not in _STACK_EFFECT_CACHE:
        table: Dict[str, Tuple[int, int]] = {}
        for pair in _STACK_EFFECT_TABLE.get(version, "").split():
            name, _, values = pair.partition(":")
            fall, _, taken = values.partition(",")
            table[name] = (int(fall), int(taken))
        _STACK_EFFECT_CACHE[version] = table
    return _STACK_EFFECT_CACHE[version]


def _popcount(value: int) -> int:
    return bin(value & 0xFF).count("1")


def stack_effect_for(opname: str, arg: Optional[int],
                     version: Tuple[int, int],
                     jump: bool = False) -> Optional[int]:
    """Net stack change of one instruction, or None when unmeasured.

    ``jump`` selects the taken-branch effect (it differs for
    ``JUMP_IF_*_OR_POP``, pre-3.12 ``FOR_ITER``/``SEND`` and the
    pre-3.11 ``SETUP_*`` handler entry).  Anything not measured for
    ``version`` is ``None``: a wrong depth would corrupt every later
    merge, so an explicit unknown is the only safe answer.
    """
    version = tuple(version[:2])
    n = int(arg) if isinstance(arg, int) else 0
    # Arg-dependent opcodes (formulas verified per version, see above).
    if opname in ("BUILD_LIST", "BUILD_SET", "BUILD_TUPLE", "BUILD_STRING"):
        return 1 - n
    if opname == "BUILD_MAP":
        return 1 - 2 * n
    if opname == "BUILD_CONST_KEY_MAP":
        return -n if version < (3, 14) else None
    if opname == "BUILD_SLICE":
        if version >= (3, 14):
            return 1 - n
        return -1 if n == 2 else (-2 if n == 3 else None)
    if opname == "UNPACK_SEQUENCE":
        return n - 1
    if opname == "UNPACK_EX":
        return (n & 0xFF) + (n >> 8)
    if opname == "CALL_FUNCTION":
        return -n
    if opname in ("CALL_FUNCTION_KW", "CALL_METHOD"):
        return -n - 1
    if opname == "CALL" and version >= (3, 12):
        # 3.12+ pops NULL+callable+args.  3.11 CALL is arg-independent
        # (-1; PRECALL accounts for the arguments) and lives in the
        # table below.
        return -n - 1
    if opname == "CALL_KW":
        return -n - 2 if version >= (3, 13) else None
    if opname == "PRECALL":
        return -n if version == (3, 11) else None
    if opname == "CALL_FUNCTION_EX" and version < (3, 14):
        if version < (3, 11):
            return -1 - (n & 1)
        if version < (3, 14):
            return -2 - (n & 1)
        # 3.14: fixed effect, in the table below.
    if opname == "FORMAT_VALUE":
        return -1 if (n & 4) else 0
    if opname == "MAKE_FUNCTION" and version < (3, 13):
        if version < (3, 11):
            return -1 - _popcount(n)
        if version < (3, 13):
            return -_popcount(n)
        # 3.13+: fixed effect, in the table below.
    if opname == "RAISE_VARARGS":
        return -n
    if opname == "LOAD_GLOBAL" and version >= (3, 11):
        return 1 + (n & 1)
    if opname == "LOAD_ATTR" and version >= (3, 12):
        return n & 1
    if opname in ("LOAD_SUPER_ATTR", "INSTRUMENTED_LOAD_SUPER_ATTR") \
            and version >= (3, 12):
        return -2 + (n & 1)
    if opname == "BUILD_INTERPOLATION" and version >= (3, 14):
        return -1 - (n & 1)
    table = _stack_table(version)
    entry = table.get(opname)
    if entry is None and opname.startswith("INSTRUMENTED_"):
        entry = table.get(opname[len("INSTRUMENTED_"):])
    if entry is None:
        return None
    return entry[1] if jump else entry[0]


def _stack_effect(instr: Any, version: Tuple[int, int],
                  jump: bool = False) -> Optional[int]:
    return stack_effect_for(getattr(instr, "opname", ""),
                            getattr(instr, "arg", None), version, jump)


# ---------------------------------------------------------------------------
# Jump targets and exception regions
# ---------------------------------------------------------------------------

def jump_target(instr: Any, version: Tuple[int, int]) -> Optional[int]:
    """Absolute target offset of a jump/setup instruction, or None.

    Recomputed for 3.9/3.10 relative jumps (see module docstring);
    otherwise the instruction's ``argval`` when it is an int, with an
    arg-based fallback for streams that do not resolve ``argval``.
    """
    opname = getattr(instr, "opname", "")
    arg = getattr(instr, "arg", None)
    offset = getattr(instr, "offset", 0)
    version = tuple(version[:2])
    if version < (3, 11) and opname in _RELATIVE_JUMPS_39_310 \
            and isinstance(arg, int):
        scale = 1 if version == (3, 9) else 2
        return offset + 2 + arg * scale
    value = getattr(instr, "argval", None)
    if isinstance(value, int):
        return value
    if not isinstance(arg, int):
        return None
    if version == (3, 9):
        return arg
    if version == (3, 10):
        return arg * 2
    if "BACKWARD" in opname:
        return offset + 2 - arg * 2
    return offset + 2 + arg * 2


def _exception_regions(code: Any, instrs: Sequence[Any],
                       version: Tuple[int, int]) -> List[Dict[str, Any]]:
    """Protected ranges for this code object.

    From 3.11 the exception table is authoritative.  Before that (and
    as a fallback when the table is absent) handler targets come from
    the ``SETUP_*`` instructions; the protected range is approximated
    as ``[setup + 2, handler)`` -- measured on the sample corpus this
    covers the try/with body and any inner handler (which is itself
    protected by the outer handler) without claiming the handler code
    as protected by itself.  The approximation is declared in each
    region's ``source``.
    """
    from .main import exception_regions

    regions = exception_regions(code)
    if regions:
        for region in regions:
            region.setdefault("source", "exception_table")
        return regions
    legacy: List[Dict[str, Any]] = []
    for instr in instrs:
        if getattr(instr, "opname", "") in SETUP_HANDLERS:
            target = jump_target(instr, version)
            if target is None:
                continue
            legacy.append({
                "start": instr.offset + 2,
                "end": target,
                "target": target,
                "depth": None,
                "lasti": False,
                "source": "setup_opcode",
                "setup_offset": instr.offset,
                "setup_opname": instr.opname,
            })
    return legacy


# ---------------------------------------------------------------------------
# CFG construction and analysis
# ---------------------------------------------------------------------------

class ControlFlowGraph:
    """Basic blocks, edges and derived structure for one code object."""

    def __init__(self, code: Any, version: Optional[Tuple[int, int]] = None):
        self.code = code
        self.version = tuple(version or sys.version_info[:2])
        self.instructions: List[Any] = []
        self.blocks: List[BasicBlock] = []
        self.regions: List[Dict[str, Any]] = []
        #: Opcodes seen that this core does not classify / cannot price.
        self.unknown_ops: Set[str] = set()
        self._block_by_offset: Dict[int, int] = {}
        self._cache: Dict[str, Any] = {}
        self._build()

    def _cache_dict(self) -> Dict[str, Any]:
        # Defensive: tests and callers may build a graph-shaped object
        # without __init__ (hand-built edge lists).
        cache = self.__dict__.get("_cache")
        if cache is None:
            cache = {}
            self.__dict__["_cache"] = cache
            self.__dict__.setdefault("unknown_ops", set())
            self.__dict__.setdefault("regions", [])
        return cache

    # -- construction ----------------------------------------------------
    def _build(self) -> None:
        from .main import get_instructions_for

        instrs = list(get_instructions_for(self.code, self.version))
        self.instructions = instrs
        if not instrs:
            return
        self.regions = _exception_regions(self.code, instrs, self.version)

        offsets = {instr.offset for instr in instrs}
        leaders: Set[int] = {instrs[0].offset}
        for position, instr in enumerate(instrs):
            opname = instr.opname
            if opname in CONDITIONAL_JUMPS or opname in UNCONDITIONAL_JUMPS \
                    or opname in LOOP_JUMPS or opname in SETUP_HANDLERS:
                target = jump_target(instr, self.version)
                if target is not None:
                    leaders.add(target)
                if position + 1 < len(instrs):
                    leaders.add(instrs[position + 1].offset)
            elif opname in TERMINATORS:
                if position + 1 < len(instrs):
                    leaders.add(instrs[position + 1].offset)
            elif "JUMP" in opname:
                # A jump spelling this core does not know: split blocks
                # around it and declare it, never silently fall through.
                self.unknown_ops.add(opname)
                target = jump_target(instr, self.version)
                if target is not None:
                    leaders.add(target)
                if position + 1 < len(instrs):
                    leaders.add(instrs[position + 1].offset)
        for region in self.regions:
            leaders.add(region["start"])
            leaders.add(region["end"])
            leaders.add(region["target"])

        starts = sorted(offset for offset in leaders if offset in offsets)
        start_set = set(starts)
        current: Optional[BasicBlock] = None
        for instr in instrs:
            if instr.offset in start_set or current is None:
                current = BasicBlock(index=len(self.blocks),
                                     start=instr.offset, end=instr.offset)
                self.blocks.append(current)
            current.instructions.append(instr)
            current.end = instr.offset + 2
            self._block_by_offset[instr.offset] = current.index
        if self.blocks:
            self.blocks[0].is_entry = True
            self.blocks[0].flags.add("entry")
        self._connect()
        self._mark_exits()
        self._annotate()

    def block_at(self, offset: int) -> Optional[BasicBlock]:
        """The block containing ``offset`` (or the next one at/after it)."""
        index = self._block_by_offset.get(offset)
        if index is not None:
            return self.blocks[index]
        for block in self.blocks:
            if block.start >= offset:
                return block
        return None

    def _add_edge(self, source: int, target_offset: Optional[int],
                  kind: str, **detail: Any) -> None:
        if target_offset is None:
            return
        block = self.block_at(target_offset)
        if block is None:
            return
        for existing in self.blocks[source].successors:
            if existing.target == block.index and existing.kind == kind \
                    and existing.detail.get("setup_offset") == \
                    detail.get("setup_offset") \
                    and existing.detail.get("region_start") == \
                    detail.get("region_start"):
                return  # exact duplicate (e.g. overlapping regions)
        edge = Edge(source=source, target=block.index, kind=kind,
                    detail=detail)
        self.blocks[source].successors.append(edge)
        block.predecessors.append(edge)

    def _connect(self) -> None:
        for block in self.blocks:
            last = block.last
            if last is None:
                continue
            opname = last.opname
            target = jump_target(last, self.version)
            fall = self._fallthrough(block)
            if opname in CONDITIONAL_JUMPS:
                sense = CONDITIONAL_JUMPS[opname]
                other = "true" if sense == "false" else "false"
                self._add_edge(block.index, target, sense,
                               condition=opname)
                self._add_edge(block.index, fall, other,
                               condition=opname)
            elif opname in LOOP_JUMPS:
                self._add_edge(block.index, target, "exhausted",
                               condition=opname)
                self._add_edge(block.index, fall, "next",
                               condition=opname)
            elif opname in UNCONDITIONAL_JUMPS:
                self._add_edge(block.index, target, "jump",
                               condition=opname)
            elif opname in TERMINATORS:
                pass  # no normal successor; exception edges below
            elif "JUMP" in opname:
                self._add_edge(block.index, target, "jump",
                               condition=opname, unknown_op=True)
                self._add_edge(block.index, fall, "fallthrough",
                               condition=opname, unknown_op=True)
            else:
                self._add_edge(block.index, fall, "fallthrough")
        for region in self.regions:
            handler = self.block_at(region["target"])
            if handler is not None:
                handler.is_exception_handler = True
                handler.flags.add("exception-handler")
            depth = region.get("depth")
            handler_depth = None
            if isinstance(depth, int):
                # CPython unwinds to ``depth``, then pushes the lasti
                # (when flagged) and the exception instance.
                handler_depth = depth + 1 + (1 if region.get("lasti") else 0)
            for block in self.blocks:
                if region["start"] <= block.start < region["end"]:
                    self._add_edge(
                        block.index, region["target"], "exception",
                        depth=depth,
                        lasti=bool(region.get("lasti", False)),
                        handler_depth=handler_depth,
                        region_start=region["start"],
                        region_end=region["end"],
                        region_source=region.get("source", "exception_table"),
                        setup_offset=region.get("setup_offset"),
                        setup_opname=region.get("setup_opname"))

    def _fallthrough(self, block: BasicBlock) -> Optional[int]:
        if block.index + 1 < len(self.blocks):
            return self.blocks[block.index + 1].start
        return None

    def _mark_exits(self) -> None:
        for block in self.blocks:
            last = block.last
            if last is not None and last.opname in TERMINATORS:
                block.is_exit = True
                block.flags.add("exit")

    def _annotate(self) -> None:
        if not self.blocks:
            return
        unreachable = set(self.unreachable_blocks())
        merges = set(self.merge_points())
        loops = self.natural_loops()
        headers = {loop.header for loop in loops}
        for block in self.blocks:
            if block.index in unreachable:
                block.flags.add("unreachable")
            if block.index in merges:
                block.flags.add("merge")
            if block.index in headers:
                block.flags.add("loop-header")
            block.loop_depth = sum(
                1 for loop in loops if block.index in loop.body)

    # -- queries ---------------------------------------------------------
    @property
    def edges(self) -> List[Edge]:
        return [edge for block in self.blocks for edge in block.successors]

    @property
    def exit_blocks(self) -> List[int]:
        return [block.index for block in self.blocks if block.is_exit]

    @property
    def exit_node(self) -> int:
        """Virtual exit node number used by post-dominators."""
        return len(self.blocks)

    def successors(self, index: int,
                   include_exception: bool = True) -> List[int]:
        return [edge.target for edge in self.blocks[index].successors
                if include_exception or edge.kind in _NORMAL_KINDS]

    def predecessors(self, index: int,
                     include_exception: bool = True) -> List[int]:
        return [edge.source for edge in self.blocks[index].predecessors
                if include_exception or edge.kind in _NORMAL_KINDS]

    def successor_edges(self, index: int,
                        include_exception: bool = True) -> List[Edge]:
        return [edge for edge in self.blocks[index].successors
                if include_exception or edge.kind in _NORMAL_KINDS]

    def reachable(self, include_exception: bool = True) -> Set[int]:
        if not self.blocks:
            return set()
        seen = {0}
        stack = [0]
        while stack:
            current = stack.pop()
            for target in self.successors(current, include_exception):
                if target not in seen:
                    seen.add(target)
                    stack.append(target)
        return seen

    def unreachable_blocks(self) -> List[int]:
        return sorted(set(range(len(self.blocks))) - self.reachable())

    def merge_points(self) -> List[int]:
        """Blocks where two or more normal paths reunite."""
        merges = []
        for block in self.blocks:
            sources = {edge.source for edge in block.predecessors
                       if edge.kind in _NORMAL_KINDS}
            if len(sources) >= 2:
                merges.append(block.index)
        return sorted(merges)

    # -- dominators ------------------------------------------------------
    def _adjacency(self, reverse: bool = False):
        """(successors, predecessors, entry) for dom/post-dom analysis.

        Post-dominators are dominators of the reversed graph with a
        virtual exit node (``len(blocks)``) whose reversed successors
        are the blocks with no normal/exception successor.
        """
        count = len(self.blocks)
        if not reverse:
            succ = {i: self.successors(i) for i in range(count)}
            pred = {i: self.predecessors(i) for i in range(count)}
            return succ, pred, 0
        exit_node = count
        succ = {i: [] for i in range(count + 1)}
        pred = {i: [] for i in range(count + 1)}
        for index in range(count):
            targets = self.successors(index)
            if not targets:
                succ[exit_node].append(index)
                pred[index].append(exit_node)
            for target in targets:
                succ[target].append(index)
                pred[index].append(target)
        return succ, pred, exit_node

    def immediate_dominators(self) -> Dict[int, Optional[int]]:
        if "idom" not in self._cache_dict():
            succ, pred, entry = self._adjacency()
            self._cache_dict()["idom"] = _immediate_dominators(succ, pred, entry)
        return self._cache_dict()["idom"]

    def post_immediate_dominators(self) -> Dict[int, Optional[int]]:
        if "ipdom" not in self._cache_dict():
            succ, pred, entry = self._adjacency(reverse=True)
            result = _immediate_dominators(succ, pred, entry)
            for block in self.blocks:
                result.setdefault(block.index, None)
            self._cache_dict()["ipdom"] = result
        return self._cache_dict()["ipdom"]

    @staticmethod
    def _sets_from_idom(idom: Dict[int, Optional[int]],
                        entry: int) -> Dict[int, Set[int]]:
        sets: Dict[int, Set[int]] = {}
        for node in idom:
            chain = set()
            current: Optional[int] = node
            guard = 0
            while current is not None and guard <= len(idom) + 1:
                chain.add(current)
                if current == entry:
                    break
                current = idom.get(current)
                guard += 1
            sets[node] = chain
        return sets

    def dominators(self) -> Dict[int, Set[int]]:
        """Dominator set per reachable block (entry dominates itself)."""
        if "dom" not in self._cache_dict():
            self._cache_dict()["dom"] = self._sets_from_idom(
                self.immediate_dominators(), 0)
        return self._cache_dict()["dom"]

    def post_dominators(self) -> Dict[int, Set[int]]:
        """Post-dominator sets; virtual exit is ``len(blocks)``.

        A block that cannot reach a terminator gets an empty set
        (declared, not omitted).
        """
        if "pdom" not in self._cache_dict():
            result = self._sets_from_idom(
                {k: v for k, v in self.post_immediate_dominators().items()
                 if v is not None or k == self.exit_node},
                self.exit_node)
            for block in self.blocks:
                result.setdefault(block.index, set())
            self._cache_dict()["pdom"] = result
        return self._cache_dict()["pdom"]

    def dominator_tree(self) -> Dict[Optional[int], List[int]]:
        return _tree_from_idom(self.immediate_dominators())

    def post_dominator_tree(self) -> Dict[Optional[int], List[int]]:
        return _tree_from_idom(self.post_immediate_dominators())

    def dominates(self, a: int, b: int) -> bool:
        return a in self.dominators().get(b, set())

    def post_dominates(self, a: int, b: int) -> bool:
        return a in self.post_dominators().get(b, set())

    def dominance_frontier(self) -> Dict[int, Set[int]]:
        """Cytron dominance frontier per reachable block."""
        if "df" in self._cache_dict():
            return self._cache_dict()["df"]
        idom = self.immediate_dominators()
        frontier: Dict[int, Set[int]] = {node: set() for node in idom}
        for block in self.blocks:
            preds = [p for p in self.predecessors(block.index)
                     if p in idom]
            if len(preds) < 2:
                continue
            for pred in preds:
                runner: Optional[int] = pred
                guard = 0
                while runner is not None and runner != idom.get(block.index) \
                        and guard <= len(idom) + 1:
                    frontier.setdefault(runner, set()).add(block.index)
                    runner = idom.get(runner)
                    guard += 1
        self._cache_dict()["df"] = frontier
        return frontier

    # -- loops -----------------------------------------------------------
    def back_edges(self) -> List[Tuple[int, int]]:
        """Normal edges whose target dominates their source."""
        dominators = self.dominators()
        result = []
        for edge in self.edges:
            if edge.kind not in _NORMAL_KINDS:
                continue
            if edge.target in dominators.get(edge.source, set()):
                result.append((edge.source, edge.target))
        return sorted(set(result))

    def natural_loops(self) -> List[Loop]:
        if "loops" in self._cache_dict():
            return self._cache_dict()["loops"]
        loops: Dict[int, Loop] = {}
        for source, header in self.back_edges():
            body = _loop_body(
                source, header,
                lambda i: self.predecessors(i, include_exception=False))
            existing = loops.get(header)
            if existing is None:
                loops[header] = Loop(header=header, body=body,
                                     backedges=[(source, header)])
            else:
                existing.body |= body
                if (source, header) not in existing.backedges:
                    existing.backedges.append((source, header))
        ordered = sorted(loops.values(), key=lambda loop: loop.header)
        for loop in ordered:
            header_block = self.blocks[loop.header]
            last = header_block.last
            if last is not None and last.opname == "FOR_ITER":
                loop.kind = "for"
            elif last is not None and last.opname in CONDITIONAL_JUMPS:
                loop.kind = "while"
            elif any(self.blocks[b].last is not None
                     and self.blocks[b].last.opname == "FOR_ITER"
                     for b in loop.body):
                loop.kind = "for"
            for block_index in sorted(loop.body):
                for edge in self.blocks[block_index].successors:
                    if edge.kind not in _NORMAL_KINDS:
                        continue
                    if edge.target not in loop.body:
                        loop.exit_edges.append(
                            (edge.source, edge.target, edge.kind))
            for edge in header_block.predecessors:
                if edge.kind in _NORMAL_KINDS \
                        and edge.source not in loop.body:
                    loop.entry_edges.append(
                        (edge.source, edge.target, edge.kind))
        self._nest(ordered)
        self._cache_dict()["loops"] = ordered
        return ordered

    def _nest(self, loops: List[Loop]) -> None:
        for loop in loops:
            best: Optional[Loop] = None
            for other in loops:
                if other is loop or not other.body:
                    continue
                if loop.body < other.body:
                    if best is None or len(other.body) < len(best.body):
                        best = other
            loop.parent = best
            if best is not None and loop not in best.children:
                best.children.append(loop)

    def loop_containing(self, index: int) -> Optional[Loop]:
        """Innermost natural loop containing ``index``, or None."""
        best: Optional[Loop] = None
        for loop in self.natural_loops():
            if index in loop.body:
                if best is None or len(loop.body) < len(best.body):
                    best = loop
        return best

    def irreducible_regions(self) -> List[Set[int]]:
        """SCCs of the normal graph with more than one entry.

        Exception edges are excluded: entering a loop body through a
        handler is not a second structured entry, and counting it
        produced false irreducible reports on plain try/except code.
        A single block with a self-edge counts when it also has an
        entry from outside that is not its loop entry... it has exactly
        one header, so it is reducible and not reported.
        """
        if "irreducible" in self._cache_dict():
            return self._cache_dict()["irreducible"]
        regions = []
        succ = lambda i: self.successors(i, include_exception=False)
        for component in _sccs(len(self.blocks), succ):
            if len(component) < 2:
                continue
            entries = [node for node in component
                       if any(source not in component
                              for source in self.predecessors(
                                  node, include_exception=False))]
            if len(entries) > 1:
                regions.append(set(component))
        self._cache_dict()["irreducible"] = regions
        return regions

    # -- stack propagation ----------------------------------------------
    def _block_stack_profile(self, block: BasicBlock):
        """(delta, min_rel, max_rel, unknown_op) for fallthrough exit."""
        delta = 0
        min_rel = 0
        max_rel = 0
        for instr in block.instructions:
            effect = _stack_effect(instr, self.version, jump=False)
            if effect is None:
                return None, None, None, getattr(instr, "opname", "?")
            delta += effect
            min_rel = min(min_rel, delta)
            max_rel = max(max_rel, delta)
        return delta, min_rel, max_rel, None

    def _edge_candidate_depth(self, edge: Edge,
                              depth_in: Dict[int, Optional[int]],
                              profiles) -> Optional[int]:
        """Depth at ``edge.target`` implied by this edge, or None."""
        if edge.kind == "exception":
            handler_depth = edge.detail.get("handler_depth")
            if isinstance(handler_depth, int):
                return handler_depth
            setup_offset = edge.detail.get("setup_offset")
            setup_opname = edge.detail.get("setup_opname")
            if setup_offset is None or setup_opname is None:
                return None
            setup_block = self.block_at(setup_offset)
            if setup_block is None:
                return None
            base = depth_in.get(setup_block.index)
            delta, _, _, unknown = profiles[setup_block.index]
            if base is None or delta is None:
                return None
            # Depth just before the SETUP instruction, plus the
            # measured handler-entry push (e.g. +6 before 3.11).
            fall = stack_effect_for(setup_opname, None, self.version)
            taken = stack_effect_for(setup_opname, None, self.version,
                                     jump=True)
            if fall is None or taken is None:
                return None
            return base + (delta - fall) + taken
        source_depth = depth_in.get(edge.source)
        if source_depth is None:
            return None
        delta, _, _, unknown = profiles[edge.source]
        if delta is None:
            return None
        last = self.blocks[edge.source].last
        if last is not None and edge.kind in (
                "jump", "true", "false", "exhausted"):
            target = jump_target(last, self.version)
            target_block = self.block_at(target) if target is not None \
                else None
            if target_block is not None and target_block.index == edge.target:
                fall = _stack_effect(last, self.version, jump=False)
                taken = _stack_effect(last, self.version, jump=True)
                if fall is None or taken is None:
                    return None
                delta = delta - fall + taken
        return source_depth + delta

    def stack_states(self) -> Dict[int, StackState]:
        """Per-block stack state; unknown depths carry a named reason."""
        if "stack" in self._cache_dict():
            return self._cache_dict()["stack"]
        profiles = {block.index: self._block_stack_profile(block)
                    for block in self.blocks}
        for block in self.blocks:
            unknown = profiles[block.index][3]
            if unknown:
                self.unknown_ops.add(unknown)
        reachable = self.reachable()
        depth_in: Dict[int, Optional[int]] = {i: None for i in reachable}
        conflict: Set[int] = set()
        if self.blocks:
            depth_in[0] = 0
        # Tentative propagation: the first known predecessor candidate
        # seeds a block (this is what lets a loop header take its
        # depth from the entry edge while the back edge is still
        # unknown); a differing candidate is a conflict.  A validation
        # cascade afterwards withdraws any depth that some reachable
        # predecessor cannot confirm, so a tentative value is never
        # reported as proven on partial evidence.
        for _ in range(len(self.blocks) * 3 + 10):
            changed = False
            for block in self.blocks:
                index = block.index
                if index == 0 or index not in reachable \
                        or index in conflict:
                    continue
                for edge in block.predecessors:
                    if edge.source not in reachable:
                        continue
                    candidate = self._edge_candidate_depth(
                        edge, depth_in, profiles)
                    if candidate is None:
                        continue
                    if depth_in[index] is None:
                        depth_in[index] = candidate
                        changed = True
                    elif depth_in[index] != candidate:
                        conflict.add(index)
                        depth_in[index] = None
                        changed = True
                        break
            if not changed:
                break
        for _ in range(len(self.blocks) + 2):
            changed = False
            for block in self.blocks:
                index = block.index
                if index == 0 or index not in reachable \
                        or depth_in.get(index) is None:
                    continue
                for edge in block.predecessors:
                    if edge.source not in reachable:
                        continue
                    candidate = self._edge_candidate_depth(
                        edge, depth_in, profiles)
                    if candidate != depth_in[index]:
                        depth_in[index] = None
                        changed = True
                        break
            if not changed:
                break
        result: Dict[int, StackState] = {}
        for block in self.blocks:
            index = block.index
            delta, min_rel, max_rel, unknown = profiles[index]
            incoming = depth_in.get(index)
            if index not in reachable:
                result[index] = StackState(None, None, reason="unreachable")
                continue
            if incoming is None:
                if index in conflict:
                    reason = "conflicting_depths"
                elif block.is_exception_handler:
                    reason = "handler_depth_unknown"
                else:
                    reason = "predecessor_depth_unknown"
                result[index] = StackState(None, None, reason=reason)
                continue
            if delta is None:
                result[index] = StackState(
                    incoming, None, reason="unknown_opcode:%s" % unknown)
                continue
            result[index] = StackState(
                incoming, incoming + delta,
                min_depth=incoming + (min_rel or 0),
                max_depth=incoming + (max_rel or 0))
        # Record each edge's stack delta where both ends are known.
        for edge in self.edges:
            source = result.get(edge.source)
            target = result.get(edge.target)
            if source is not None and target is not None \
                    and source.depth_in is not None \
                    and target.depth_in is not None:
                edge.detail["stack_delta"] = \
                    target.depth_in - source.depth_in
            else:
                edge.detail.setdefault("stack_delta", None)
        self._cache_dict()["stack"] = result
        return result

    def stack_depths(self) -> Dict[int, Tuple[Optional[int], Optional[int]]]:
        """``block -> (depth_in, depth_out)``; None where unknowable."""
        return {index: (state.depth_in, state.depth_out)
                for index, state in self.stack_states().items()}

    # -- structuring -----------------------------------------------------
    def structure(self) -> StructuredNode:
        """Structured region tree partitioning the reachable blocks.

        See ``StructuredNode`` for the node contract.  The root's
        ``detail["structured"]`` is False (with named reasons in
        ``detail["unstructured"]``) when irreducible/goto edges had to
        be declared or the depth guard tripped; blocks are still
        partitioned exactly once in that case.
        """
        if "structure" in self._cache_dict():
            return self._cache_dict()["structure"]
        if not self.blocks:
            root = StructuredNode(kind="sequence",
                                  detail={"structured": True})
            self._cache_dict()["structure"] = root
            return root
        builder = _Structurer(self)
        root = builder.build()
        self._cache_dict()["structure"] = root
        return root

    # -- rendering -------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        depths = self.stack_states()
        return {
            "name": getattr(self.code, "co_name", "<code>"),
            "version": list(self.version),
            "blocks": [{
                "index": block.index,
                "start": block.start,
                "end": block.end,
                "opnames": block.opnames(),
                "flags": sorted(block.flags),
                "loop_depth": block.loop_depth,
                "stack_in": depths[block.index].depth_in,
                "stack_out": depths[block.index].depth_out,
                "stack_reason": depths[block.index].reason,
                "successors": [{
                    "target": edge.target, "kind": edge.kind,
                    "detail": {k: v for k, v in edge.detail.items()
                               if isinstance(v, (str, int, float, bool,
                                                 type(None)))},
                } for edge in block.successors],
            } for block in self.blocks],
            "loops": [{
                "header": loop.header, "kind": loop.kind,
                "body": sorted(loop.body), "exits": loop.exits,
                "backedges": [list(e) for e in loop.backedges],
            } for loop in self.natural_loops()],
            "irreducible_regions": [sorted(r)
                                    for r in self.irreducible_regions()],
            "unreachable": self.unreachable_blocks(),
            "merge_points": self.merge_points(),
            "unknown_ops": sorted(self.unknown_ops),
        }

    def describe(self) -> str:
        lines = ["CFG for %s (Python %d.%d): %d blocks, %d edges"
                 % (getattr(self.code, "co_name", "<code>"),
                    self.version[0], self.version[1],
                    len(self.blocks), len(self.edges))]
        depths = self.stack_states()
        for block in self.blocks:
            state = depths[block.index]
            lines.append("  %s%s  stack %s->%s%s"
                         % (block.describe(),
                            (" [" + ",".join(sorted(block.flags)) + "]")
                            if block.flags else "",
                            "?" if state.depth_in is None else state.depth_in,
                            "?" if state.depth_out is None
                            else state.depth_out,
                            (" (%s)" % state.reason) if state.reason else ""))
            for edge in block.successors:
                extra = ""
                if edge.kind == "exception":
                    extra = " depth=%s lasti=%s handler_depth=%s" % (
                        edge.detail.get("depth"), edge.detail.get("lasti"),
                        edge.detail.get("handler_depth"))
                lines.append("      -> %d (%s)%s"
                             % (edge.target, edge.kind, extra))
        for loop in self.natural_loops():
            lines.append("  " + loop.describe())
        for region in self.irreducible_regions():
            lines.append("  irreducible region %s" % sorted(region))
        return "\n".join(lines)


class _Structurer:
    """Recursive-descent structuring with declared fallbacks."""

    MAX_DEPTH = 300

    def __init__(self, graph: ControlFlowGraph):
        self.graph = graph
        self.emitted: Set[int] = set()
        self.unstructured: List[str] = []
        self.active_loops: Set[int] = set()
        self.active_regions: Set[Tuple[int, int]] = set()
        self.loops_by_header = {loop.header: loop
                                for loop in graph.natural_loops()}
        self.irreducible = graph.irreducible_regions()
        self.ipdom = graph.post_immediate_dominators()

    # -- helpers ---------------------------------------------------------
    def _leaf(self, index: int) -> StructuredNode:
        self.emitted.add(index)
        return StructuredNode(kind="block", blocks={index}, header=index)

    def _goto(self, index: int, reason: str) -> StructuredNode:
        kind = "irreducible" if any(index in r for r in self.irreducible) \
            else "goto"
        self.unstructured.append("%s:%d" % (reason, index))
        return StructuredNode(
            kind=kind, blocks=set(), header=index,
            detail={"edges": [[e.source, e.target, e.kind]
                              for e in self.graph.edges
                              if e.target == index
                              and e.kind in _NORMAL_KINDS],
                    "reason": reason})

    def _normal_targets(self, index: int) -> Dict[str, int]:
        targets: Dict[str, int] = {}
        for edge in self.graph.blocks[index].successors:
            if edge.kind in _NORMAL_KINDS:
                targets.setdefault(edge.kind, edge.target)
        return targets

    def _merge_of(self, index: int) -> Optional[int]:
        merge = self.ipdom.get(index)
        if merge is None or merge >= len(self.graph.blocks):
            return None
        return merge

    def _region_starting_at(self, index: int) -> Optional[Dict[str, Any]]:
        block = self.graph.blocks[index]
        candidates = []
        for region in self.graph.regions:
            if region["start"] != block.start:
                continue
            if (region["start"], region["target"]) in self.active_regions:
                continue
            handler = self.graph.block_at(region["target"])
            if handler is None or handler.index in self.emitted:
                continue
            candidates.append(region)
        if not candidates:
            return None
        # Innermost region first; outer regions nest around it.
        candidates.sort(key=lambda r: (r["end"] - r["start"], r["target"]))
        return candidates[0]

    # -- main descent ----------------------------------------------------
    def build(self) -> StructuredNode:
        root, _ = self._descend(0, frozenset(), 0)
        reachable = self.graph.reachable()
        missing = sorted(reachable - self.emitted)
        if missing:
            self.unstructured.append("unstructured_blocks:%s" % missing)
            root.children.append(StructuredNode(
                kind="sequence",
                blocks=set(missing),
                children=[self._leaf(index) for index in missing],
                detail={"reason": "not_reached_by_structuring"}))
            root.blocks |= set(missing)
        root.detail["structured"] = not self.unstructured
        root.detail["unstructured"] = list(self.unstructured)
        root.detail["irreducible_regions"] = [
            sorted(r) for r in self.irreducible]
        return root

    def _descend(self, entry: Optional[int], stops: frozenset,
                 depth: int) -> Tuple[StructuredNode, Optional[int]]:
        children: List[StructuredNode] = []
        blocks: Set[int] = set()
        cur = entry
        guard: Set[int] = set()
        while cur is not None and cur not in stops:
            if cur in self.emitted and self.graph.blocks[cur].is_exit:
                # Shared return/raise tail: the branch simply ends
                # there; the block is emitted once, in whichever
                # branch reached it first.
                cur = None
                break
            if cur in self.emitted or cur in guard:
                children.append(self._goto(cur, "reentered_block"))
                cur = None
                break
            if depth > self.MAX_DEPTH:
                children.append(self._goto(cur, "structure_depth_guard"))
                cur = None
                break
            guard.add(cur)
            loop = self.loops_by_header.get(cur)
            if loop is not None and cur not in self.active_loops:
                node, cur = self._emit_loop(loop, stops, depth)
                children.append(node)
                blocks |= node.blocks
                continue
            region = self._region_starting_at(cur)
            if region is not None:
                node, cur = self._emit_try(region, cur, stops, depth)
                children.append(node)
                blocks |= node.blocks
                continue
            block = self.graph.blocks[cur]
            last = block.last
            targets = self._normal_targets(cur)
            if last is not None and last.opname in CONDITIONAL_JUMPS \
                    and "true" in targets and "false" in targets \
                    and targets["true"] != targets["false"]:
                node, cur = self._emit_if(cur, targets, stops, depth)
                children.append(node)
                blocks |= node.blocks
                continue
            leaf = self._leaf(cur)
            children.append(leaf)
            blocks.add(cur)
            distinct = sorted(set(targets.values()))
            if len(distinct) == 1:
                cur = distinct[0]
            elif len(distinct) > 1:
                children.append(self._goto(
                    cur, "multiple_normal_successors"))
                cur = None
            else:
                cur = None
        return StructuredNode(kind="sequence", blocks=blocks,
                              children=children), cur

    def _emit_if(self, header: int, targets: Dict[str, int],
                 stops: frozenset, depth: int):
        merge = self._merge_of(header)
        inner_stops = stops | ({merge} if merge is not None else set())
        leaf = self._leaf(header)
        # Short-circuit / match chains share a tail block between the
        # branches; stopping each branch at the other's entry keeps
        # the partition exact instead of re-entering emitted blocks.
        true_node, _ = self._descend(
            targets["true"], inner_stops | {targets["false"]}, depth + 1)
        false_node, _ = self._descend(
            targets["false"], inner_stops | {targets["true"]}, depth + 1)
        block = self.graph.blocks[header]
        kind = "match" if any(op in _MATCH_OPS
                              for op in block.opnames()) else "if"
        node = StructuredNode(
            kind=kind,
            blocks={header} | true_node.blocks | false_node.blocks,
            header=header, children=[true_node, false_node],
            merge=merge,
            detail={"condition_op": getattr(block.last, "opname", "?"),
                    "true_target": targets["true"],
                    "false_target": targets["false"]})
        return node, merge

    def _emit_loop(self, loop: Loop, stops: frozenset, depth: int):
        header = loop.header
        block = self.graph.blocks[header]
        last = block.last
        targets = self._normal_targets(header)
        body_entry: Optional[int] = None
        continue_at: Optional[int] = None
        if last is not None and last.opname == "FOR_ITER":
            body_entry = targets.get("next")
            continue_at = targets.get("exhausted")
        elif last is not None and last.opname in CONDITIONAL_JUMPS:
            for sense in ("true", "false"):
                target = targets.get(sense)
                if target is not None and target in loop.body \
                        and target != header:
                    body_entry = target
                elif target is not None and target not in loop.body:
                    continue_at = target
            if body_entry is None:
                # Rotated loop: header test jumps back into the body
                # from a later block; enter via any body successor.
                for target in sorted(set(targets.values())):
                    if target in loop.body and target != header:
                        body_entry = target
                        break
        else:
            for target in sorted(set(targets.values())):
                if target in loop.body and target != header:
                    body_entry = target
                elif target not in loop.body:
                    continue_at = target
        if continue_at is None:
            continue_at = self._merge_of(header)
            if continue_at in loop.body:
                continue_at = loop.exits[0] if loop.exits else None
        self.active_loops.add(header)
        leaf = self._leaf(header)
        if body_entry is not None and body_entry in loop.body:
            body_node, _ = self._descend(
                body_entry, stops | {header}, depth + 1)
        else:
            body_node = StructuredNode(kind="sequence")
        # Body blocks the descent could not reach in structured order
        # are declared, not dropped.
        leftover = sorted((loop.body & self.graph.reachable())
                          - self.emitted)
        children = [StructuredNode(kind="sequence", blocks={header},
                                   children=[leaf]), body_node]
        blocks = {header} | body_node.blocks
        if leftover:
            self.unstructured.append(
                "loop_body_unstructured:%d:%s" % (header, leftover))
            children.append(StructuredNode(
                kind="sequence", blocks=set(leftover),
                children=[self._leaf(index) for index in leftover],
                detail={"reason": "loop_body_not_structured"}))
            blocks |= set(leftover)
        self.active_loops.discard(header)
        node = StructuredNode(
            kind="loop", blocks=blocks, header=header,
            children=children, exits=loop.exits,
            detail={"loop_kind": loop.kind,
                    "backedges": [list(e) for e in loop.backedges]})
        return node, continue_at

    def _emit_try(self, region: Dict[str, Any], entry: int,
                  stops: frozenset, depth: int):
        handler_block = self.graph.block_at(region["target"])
        handler = handler_block.index if handler_block else None
        merge = self._merge_of(entry)
        key = (region["start"], region["target"])
        self.active_regions.add(key)
        inner_stops = stops | ({merge} if merge is not None else set()) \
            | ({handler} if handler is not None else set())
        body_node, _ = self._descend(entry, inner_stops, depth + 1)
        if handler is not None and handler not in self.emitted \
                and handler not in stops:
            handler_node, _ = self._descend(
                handler,
                stops | ({merge} if merge is not None else set()),
                depth + 1)
        else:
            handler_node = StructuredNode(kind="sequence")
        self.active_regions.discard(key)
        node = StructuredNode(
            kind="try",
            blocks=body_node.blocks | handler_node.blocks,
            header=entry, children=[body_node, handler_node],
            merge=merge, handler=handler,
            detail={"region_start": region["start"],
                    "region_end": region["end"],
                    "region_target": region["target"],
                    "depth": region.get("depth"),
                    "lasti": bool(region.get("lasti", False)),
                    "source": region.get("source", "exception_table")})
        return node, merge


# ---------------------------------------------------------------------------
# Algorithms (iterative; no recursion limits on large functions)
# ---------------------------------------------------------------------------

def _immediate_dominators(succ: Dict[int, List[int]],
                          pred: Dict[int, List[int]],
                          entry: int) -> Dict[int, Optional[int]]:
    """Cooper et al. iterative immediate-dominator algorithm.

    Returns ``node -> idom`` for nodes reachable from ``entry``
    (``idom[entry] is None``); unreachable nodes are absent.
    """
    if entry not in succ:
        return {}
    # Iterative DFS postorder.
    postorder: List[int] = []
    seen = {entry}
    stack: List[Tuple[int, int]] = [(entry, 0)]
    while stack:
        node, child_index = stack[-1]
        children = succ.get(node, [])
        if child_index < len(children):
            stack[-1] = (node, child_index + 1)
            target = children[child_index]
            if target not in seen:
                seen.add(target)
                stack.append((target, 0))
        else:
            postorder.append(node)
            stack.pop()
    order = {node: index for index, node in enumerate(postorder)}
    idom: Dict[int, Optional[int]] = {entry: None}

    def intersect(a: int, b: int) -> int:
        while a != b:
            while order[a] < order[b]:
                a = idom[a]  # type: ignore[assignment]
            while order[b] < order[a]:
                b = idom[b]  # type: ignore[assignment]
        return a

    changed = True
    guard = 0
    while changed and guard < 10000:
        changed = False
        guard += 1
        for node in reversed(postorder):
            if node == entry:
                continue
            processed = [p for p in pred.get(node, []) if p in idom]
            if not processed:
                continue
            new_idom = processed[0]
            for other in processed[1:]:
                new_idom = intersect(other, new_idom)
            if idom.get(node) != new_idom:
                idom[node] = new_idom
                changed = True
    return idom


def _tree_from_idom(idom: Dict[int, Optional[int]]
                    ) -> Dict[Optional[int], List[int]]:
    tree: Dict[Optional[int], List[int]] = {}
    for node, parent in idom.items():
        tree.setdefault(parent, []).append(node)
    for children in tree.values():
        children.sort()
    return tree


def _loop_body(source: int, header: int, predecessors) -> Set[int]:
    """Natural-loop body: header plus everything reaching ``source``."""
    body = {header}
    stack = [source]
    while stack:
        node = stack.pop()
        if node in body:
            continue
        body.add(node)
        for pred in predecessors(node):
            if pred != header and pred not in body:
                stack.append(pred)
    return body


def _sccs(count: int, successors) -> List[List[int]]:
    """Tarjan's strongly connected components, iterative."""
    index_of: Dict[int, int] = {}
    low: Dict[int, int] = {}
    on_stack: Set[int] = set()
    stack: List[int] = []
    result: List[List[int]] = []
    counter = 0
    for root in range(count):
        if root in index_of:
            continue
        work: List[Tuple[int, int]] = [(root, 0)]
        while work:
            node, child_index = work[-1]
            if child_index == 0:
                index_of[node] = counter
                low[node] = counter
                counter += 1
                stack.append(node)
                on_stack.add(node)
            children = sorted(successors(node))
            if child_index < len(children):
                work[-1] = (node, child_index + 1)
                target = children[child_index]
                if target not in index_of:
                    work.append((target, 0))
                elif target in on_stack:
                    low[node] = min(low[node], index_of[target])
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index_of[node]:
                component = []
                while True:
                    other = stack.pop()
                    on_stack.discard(other)
                    component.append(other)
                    if other == node:
                        break
                result.append(sorted(component))
    return result


def build_cfg(code: Any, version: Optional[Tuple[int, int]] = None
              ) -> ControlFlowGraph:
    """Build a control-flow graph for ``code`` (real or ``CodeLike``)."""
    return ControlFlowGraph(code, version)
