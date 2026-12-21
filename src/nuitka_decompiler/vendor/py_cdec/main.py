#!/usr/bin/env python3
"""Strong best-effort .pyc / marshal / source analyzer and decompiler.

This file favors readable, syntactically valid output over exact bytecode
reconstruction. It is intentionally heuristic, but it is more careful than a
plain stack printer:
- version-aware .pyc header handling (Python 3.6-3.14 magics),
- cross-version decoding for Python 3.9-3.14 bytecode, so a .pyc of any
  of those versions decompiles on any host: the embedded opcode tables,
  inline-cache layout, jump-argument form and marshal code-object layout
  for each version replace the host's ``dis`` and ``marshal``, which
  misread foreign versions,
- marshal extraction from .py source,
- stack-based reconstruction of calls, attributes, literals, subscripts,
  imports, and assignments,
- basic support for comprehensions, f-strings, and unpacking,
- post-processing that repairs common decompiler artifacts,
- AST-based cleanup when the emitted source is parseable.

Control flow is partly reconstructed on every supported version
(3.9-3.14): if/elif/else, while and for (with break/continue) come from
a block pass over jump targets, and ternary expressions, and/or,
JUMP_IF_*_OR_POP operands and inlined list/set/dict comprehensions are
folded back into single expressions.  try/except/finally, except*,
match, chained comparisons and walrus inside expressions are still
emitted flat, and those cases are measured, not hidden, in the
nuitka-decompiler suite.
"""

from __future__ import annotations

import argparse
import ast
import dis
import io
import marshal
import re
import sys
import tokenize
import types
import weakref
from dataclasses import dataclass
from pathlib import Path
from types import CodeType
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    import autopep8  # type: ignore
except Exception:  # pragma: no cover
    autopep8 = None


# Pyc magics verified against real interpreters: 3.13.18 reports
# importlib.util.MAGIC_NUMBER == f3 0d 0d 0a (3571) and 3.14.10 reports
# 2b 0e 0d 0a (3627), measured 2026-12-21 via uv-installed CPython.
# (An earlier table had ee 0d for 3.13, a pre-release magic that no
# released 3.13 interpreter emits.)
MAGIC_TO_VERSION: Dict[bytes, Tuple[int, int]] = {
    b"\x33\x0d\x0d\x0a": (3, 6),
    b"\x42\x0d\x0d\x0a": (3, 7),
    b"\x55\x0d\x0d\x0a": (3, 8),
    b"\x61\x0d\x0d\x0a": (3, 9),
    b"\x6f\x0d\x0d\x0a": (3, 10),
    b"\xa7\x0d\x0d\x0a": (3, 11),
    b"\xcb\x0d\x0d\x0a": (3, 12),
    b"\xf3\x0d\x0d\x0a": (3, 13),
    b"\x2b\x0e\x0d\x0a": (3, 14),
}

HEADER_SIZE_CANDIDATES: Dict[Tuple[int, int], Tuple[int, ...]] = {
    (3, 6): (12, 16),
    (3, 7): (16, 12),
    (3, 8): (16, 12),
    (3, 9): (16, 12),
    (3, 10): (16, 12),
    (3, 11): (16, 20, 12),
    (3, 12): (16, 20, 12),
    (3, 13): (16, 20, 12),
    (3, 14): (16, 20, 12),
}
DEFAULT_HEADER_SIZES = (16, 12, 20, 8)

SKIP_OPS = {
    "CACHE",
    "EXTENDED_ARG",
    "NOP",
    "RESUME",
    "RESUME_QUICK",
    "PUSH_NULL",
    "PRECALL",
    "COPY_FREE_VARS",
    "MAKE_CELL",
    "RETURN_GENERATOR",
    "SETUP_ANNOTATIONS",
    "SETUP_WITH",
    "SETUP_FINALLY",
    "SETUP_CLEANUP",
    "POP_BLOCK",
    "WITH_EXCEPT_START",
    "TO_BOOL",
    # Python 3.14 additions with no expression-stack effect in this
    # flattened model (NOT_TAKEN is a jump-prediction marker).
    "NOT_TAKEN",
    "ANNOTATIONS_PLACEHOLDER",
    "INTERPRETER_EXIT",
    "EXIT_INIT_CHECK",
    "END_SEND",
    "CLEANUP_THROW",
    "MATCH_KEYS",
    "MATCH_MAPPING",
    "MATCH_SEQUENCE",
    "RERAISE",
}

LOAD_OPS = {
    "LOAD_CONST",
    "LOAD_FAST",
    "LOAD_NAME",
    "LOAD_GLOBAL",
    "LOAD_DEREF",
    "LOAD_CLOSURE",
    "LOAD_CLASSDEREF",
    "LOAD_ATTR",
    "LOAD_METHOD",
    "LOAD_BUILD_CLASS",
    "LOAD_ASSERTION_ERROR",
    "LOAD_FAST_LOAD_FAST",
    "LOAD_FAST_AND_CLEAR",
    "LOAD_FAST_CHECK",
    "LOAD_LOCALS",
    "LOAD_FROM_DICT_OR_GLOBALS",
    "LOAD_FROM_DICT_OR_DEREF",
    # Python 3.14: small ints, borrowed locals, common constants and
    # special-method loads replaced LOAD_CONST/LOAD_FAST/LOAD_ATTR
    # forms; without these the expression stack empties and every
    # recovered line degrades to ``<?>`` placeholders.
    "LOAD_SMALL_INT",
    "LOAD_FAST_BORROW",
    "LOAD_COMMON_CONSTANT",
    "LOAD_SPECIAL",
}

STORE_OPS = {
    "STORE_FAST",
    "STORE_NAME",
    "STORE_GLOBAL",
    "STORE_DEREF",
    "STORE_ATTR",
    "STORE_SUBSCR",
    "STORE_FAST_LOAD_FAST",
    "STORE_FAST_STORE_FAST",
    "STORE_FAST_MAYBE_NULL",
}

UNARY_SYMBOLS = {
    "UNARY_POSITIVE": "+",
    "UNARY_NEGATIVE": "-",
    "UNARY_NOT": "not",
    "UNARY_INVERT": "~",
}

BINARY_SYMBOLS = {
    "BINARY_ADD": "+",
    "BINARY_AND": "&",
    "BINARY_FLOOR_DIVIDE": "//",
    "BINARY_LSHIFT": "<<",
    "BINARY_MATRIX_MULTIPLY": "@",
    "BINARY_MODULO": "%",
    "BINARY_MULTIPLY": "*",
    "BINARY_OR": "|",
    "BINARY_POWER": "**",
    "BINARY_RSHIFT": ">>",
    "BINARY_SUBTRACT": "-",
    "BINARY_TRUE_DIVIDE": "/",
    "BINARY_XOR": "^",
    "INPLACE_ADD": "+=",
    "INPLACE_AND": "&=",
    "INPLACE_FLOOR_DIVIDE": "//=",
    "INPLACE_LSHIFT": "<<=",
    "INPLACE_MATRIX_MULTIPLY": "@=",
    "INPLACE_MODULO": "%=",
    "INPLACE_MULTIPLY": "*=",
    "INPLACE_OR": "|=",
    "INPLACE_POWER": "**=",
    "INPLACE_RSHIFT": ">>=",
    "INPLACE_SUBTRACT": "-=",
    "INPLACE_TRUE_DIVIDE": "/=",
    "INPLACE_XOR": "^=",
}

COMPARE_OP_NAMES = {
    0: "<",
    1: "<=",
    2: "==",
    3: "!=",
    4: ">",
    5: ">=",
    6: "in",
    7: "not in",
    8: "is",
    9: "is not",
    10: "exception match",
}

JUMP_PREFIXES = ("JUMP_", "POP_JUMP_", "FOR_ITER", "SEND")


@dataclass(frozen=True)
class PycHeader:
    version: Optional[Tuple[int, int]]
    header_size: int
    raw_magic: bytes
    bitfield: Optional[int] = None


@dataclass
class StackEntry:
    expr: str
    origin: str = "unknown"
    is_temp: bool = True
    kind: str = "expr"  # expr | name | literal | call | attr | import | statement | unknown
    import_module: Optional[str] = None
    import_name: Optional[str] = None
    code_name: Optional[str] = None


class SafeStack:
    def __init__(self) -> None:
        self._items: List[StackEntry] = []

    def push(
        self,
        expr: str,
        origin: str = "unknown",
        is_temp: bool = True,
        kind: str = "expr",
        import_module: Optional[str] = None,
        import_name: Optional[str] = None,
        code_name: Optional[str] = None,
    ) -> None:
        self._items.append(
            StackEntry(
                expr=expr,
                origin=origin,
                is_temp=is_temp,
                kind=kind,
                import_module=import_module,
                import_name=import_name,
                code_name=code_name,
            )
        )

    def pop(self, fallback: str = "<?>") -> StackEntry:
        if self._items:
            return self._items.pop()
        return StackEntry(fallback, origin="fallback", is_temp=False, kind="unknown")

    def peek(self, fallback: str = "<?>") -> StackEntry:
        if self._items:
            return self._items[-1]
        return StackEntry(fallback, origin="fallback", is_temp=False, kind="unknown")

    def peek_at(self, depth: int) -> Optional[StackEntry]:
        """Entry ``depth`` below the top (1 = top), or None."""
        if 1 <= depth <= len(self._items):
            return self._items[-depth]
        return None

    def copy(self, depth: int) -> None:
        """COPY n: duplicate the entry n below the top.

        PUSH_NULL is not modelled, so depths can be off by the number
        of skipped NULLs; an out-of-range depth is a no-op rather than
        corrupting the stack with a placeholder.
        """
        entry = self.peek_at(depth)
        if entry is not None:
            self._items.append(
                StackEntry(
                    entry.expr,
                    origin="COPY",
                    is_temp=entry.is_temp,
                    kind=entry.kind,
                    import_module=entry.import_module,
                    import_name=entry.import_name,
                    code_name=entry.code_name,
                )
            )

    def swap(self, depth: int) -> None:
        """SWAP n: exchange the top entry with the one n below it."""
        if 2 <= depth <= len(self._items):
            self._items[-1], self._items[-depth] = (
                self._items[-depth],
                self._items[-1],
            )

    def clear(self) -> None:
        self._items.clear()

    def __len__(self) -> int:
        return len(self._items)

    def __bool__(self) -> bool:
        return bool(self._items)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def safe_str(value: Any) -> str:
    try:
        return str(value)
    except Exception:
        return f"<{type(value).__name__}>"


def safe_repr(value: Any, max_length: int = 120) -> str:
    try:
        if _is_code_like(value):
            return f"<code object {value.co_name}>"
        if isinstance(value, types.FunctionType):
            return f"<function {value.__name__}>"
        if isinstance(value, types.ModuleType):
            return f"<module {value.__name__}>"
        text = repr(value)
        if len(text) > max_length:
            return text[: max_length - 3] + "..."
        return text
    except Exception:
        return f"<{type(value).__name__}>"


def sanitize_identifier(name: str, fallback: str = "_obj") -> str:
    text = safe_str(name).strip()
    if not text:
        return fallback

    aliases = {
        "<module>": "module",
        "<lambda>": "lambda_func",
        "<genexpr>": "genexpr",
        "<listcomp>": "listcomp",
        "<setcomp>": "setcomp",
        "<dictcomp>": "dictcomp",
    }
    if text in aliases:
        return aliases[text]

    cleaned: List[str] = []
    for ch in text:
        cleaned.append(ch if (ch.isalnum() or ch == "_") else "_")
    # Preserve leading/trailing underscores: dunder names such as
    # __init__ must survive (stripping them produced ``def init``).
    result = "".join(cleaned)
    if not result.strip("_"):
        return fallback
    if result[0].isdigit():
        result = "_" + result
    return result


def sanitize_param_name(name: str, index: int) -> str:
    return sanitize_identifier(name, fallback=f"_arg{index}")


def normalize_module_name(name: Any) -> str:
    text = safe_str(name).strip()
    text = text.replace("NULL + ", "").replace("NULL+", "")
    return text or "unknown_module"


def _version_banner() -> str:
    """One-line interpreter version for the recovered-source header.

    ``sys.version`` carries an embedded newline when the build string is
    multi-line (seen on 3.9 builds), which would break out of the
    comment and make the whole recovered file a syntax error.
    """
    return " ".join(str(sys.version).split())


def format_exception(exc: BaseException) -> str:
    return f"{exc.__class__.__name__}: {exc}"


def get_dis_kwargs() -> Dict[str, Any]:
    kwargs: Dict[str, Any] = {}
    try:
        params = dis.get_instructions.__code__.co_varnames  # type: ignore[attr-defined]
    except Exception:
        params = ()
    if "show_caches" in params:
        kwargs["show_caches"] = False
    if "adaptive" in params:
        kwargs["adaptive"] = False
    if "show_offsets" in params:
        kwargs["show_offsets"] = False
    return kwargs


# ---------------------------------------------------------------------------
# Cross-version instruction decoding (Python 3.13 / 3.14 bytecode)
#
# A marshalled code object from CPython 3.13/3.14 loads on older hosts,
# but the host ``dis`` module decodes it with the wrong opcode table
# (3.14 renumbered almost every opcode and added LOAD_SMALL_INT,
# LOAD_FAST_BORROW, LOAD_COMMON_CONSTANT, LOAD_SPECIAL, POP_ITER and
# BINARY_OP-subscript, dropping RETURN_CONST/BINARY_SUBSCR/LOAD_METHOD).
# The tables below were extracted from real uv-installed CPython
# 3.13.18 / 3.14.10 interpreters (``opcode.opmap``,
# ``opcode._inline_cache_entries``, ``dis._nb_ops``) on 2026-12-21.
# They let this decompiler read 3.13/3.14 bytecode on any host; on a
# matching host the native ``dis`` path is used instead.
# ---------------------------------------------------------------------------

_OPCODE_NAMES_314 = (
    "CACHE,BINARY_SLICE,BUILD_TEMPLATE,,CALL_FUNCTION_EX,CHECK_EG_MATCH,CHECK_EXC_MATCH,CLEANUP_THROW"
    ",DELETE_SUBSCR,END_FOR,END_SEND,EXIT_INIT_CHECK,FORMAT_SIMPLE,FORMAT_WITH_SPEC,GET_AITER,GET_ANE"
    "XT,GET_ITER,RESERVED,GET_LEN,GET_YIELD_FROM_ITER,INTERPRETER_EXIT,LOAD_BUILD_CLASS,LOAD_LOCALS,M"
    "AKE_FUNCTION,MATCH_KEYS,MATCH_MAPPING,MATCH_SEQUENCE,NOP,NOT_TAKEN,POP_EXCEPT,POP_ITER,POP_TOP,P"
    "USH_EXC_INFO,PUSH_NULL,RETURN_GENERATOR,RETURN_VALUE,SETUP_ANNOTATIONS,STORE_SLICE,STORE_SUBSCR,"
    "TO_BOOL,UNARY_INVERT,UNARY_NEGATIVE,UNARY_NOT,WITH_EXCEPT_START,BINARY_OP,BUILD_INTERPOLATION,BU"
    "ILD_LIST,BUILD_MAP,BUILD_SET,BUILD_SLICE,BUILD_STRING,BUILD_TUPLE,CALL,CALL_INTRINSIC_1,CALL_INT"
    "RINSIC_2,CALL_KW,COMPARE_OP,CONTAINS_OP,CONVERT_VALUE,COPY,COPY_FREE_VARS,DELETE_ATTR,DELETE_DER"
    "EF,DELETE_FAST,DELETE_GLOBAL,DELETE_NAME,DICT_MERGE,DICT_UPDATE,END_ASYNC_FOR,EXTENDED_ARG,FOR_I"
    "TER,GET_AWAITABLE,IMPORT_FROM,IMPORT_NAME,IS_OP,JUMP_BACKWARD,JUMP_BACKWARD_NO_INTERRUPT,JUMP_FO"
    "RWARD,LIST_APPEND,LIST_EXTEND,LOAD_ATTR,LOAD_COMMON_CONSTANT,LOAD_CONST,LOAD_DEREF,LOAD_FAST,LOA"
    "D_FAST_AND_CLEAR,LOAD_FAST_BORROW,LOAD_FAST_BORROW_LOAD_FAST_BORROW,LOAD_FAST_CHECK,LOAD_FAST_LO"
    "AD_FAST,LOAD_FROM_DICT_OR_DEREF,LOAD_FROM_DICT_OR_GLOBALS,LOAD_GLOBAL,LOAD_NAME,LOAD_SMALL_INT,L"
    "OAD_SPECIAL,LOAD_SUPER_ATTR,MAKE_CELL,MAP_ADD,MATCH_CLASS,POP_JUMP_IF_FALSE,POP_JUMP_IF_NONE,POP"
    "_JUMP_IF_NOT_NONE,POP_JUMP_IF_TRUE,RAISE_VARARGS,RERAISE,SEND,SET_ADD,SET_FUNCTION_ATTRIBUTE,SET"
    "_UPDATE,STORE_ATTR,STORE_DEREF,STORE_FAST,STORE_FAST_LOAD_FAST,STORE_FAST_STORE_FAST,STORE_GLOBA"
    "L,STORE_NAME,SWAP,UNPACK_EX,UNPACK_SEQUENCE,YIELD_VALUE,,,,,,,,RESUME,,,,,,,,,,,,,,,,,,,,,,,,,,,"
    ",,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,INSTRUMENTED_END_"
    "FOR,INSTRUMENTED_POP_ITER,INSTRUMENTED_END_SEND,INSTRUMENTED_FOR_ITER,INSTRUMENTED_INSTRUCTION,I"
    "NSTRUMENTED_JUMP_FORWARD,INSTRUMENTED_NOT_TAKEN,INSTRUMENTED_POP_JUMP_IF_TRUE,INSTRUMENTED_POP_J"
    "UMP_IF_FALSE,INSTRUMENTED_POP_JUMP_IF_NONE,INSTRUMENTED_POP_JUMP_IF_NOT_NONE,INSTRUMENTED_RESUME"
    ",INSTRUMENTED_RETURN_VALUE,INSTRUMENTED_YIELD_VALUE,INSTRUMENTED_END_ASYNC_FOR,INSTRUMENTED_LOAD"
    "_SUPER_ATTR,INSTRUMENTED_CALL,INSTRUMENTED_CALL_KW,INSTRUMENTED_CALL_FUNCTION_EX,INSTRUMENTED_JU"
    "MP_BACKWARD,INSTRUMENTED_LINE,ENTER_EXECUTOR,ANNOTATIONS_PLACEHOLDER,JUMP,JUMP_IF_FALSE,JUMP_IF_"
    "TRUE,JUMP_NO_INTERRUPT,LOAD_CLOSURE,POP_BLOCK,SETUP_CLEANUP,SETUP_FINALLY,SETUP_WITH,STORE_FAST_"
    "MAYBE_NULL"
)
_OPCODE_NAMES_313 = (
    "CACHE,BEFORE_ASYNC_WITH,BEFORE_WITH,,BINARY_SLICE,BINARY_SUBSCR,CHECK_EG_MATCH,CHECK_EXC_MATCH,C"
    "LEANUP_THROW,DELETE_SUBSCR,END_ASYNC_FOR,END_FOR,END_SEND,EXIT_INIT_CHECK,FORMAT_SIMPLE,FORMAT_W"
    "ITH_SPEC,GET_AITER,RESERVED,GET_ANEXT,GET_ITER,GET_LEN,GET_YIELD_FROM_ITER,INTERPRETER_EXIT,LOAD"
    "_ASSERTION_ERROR,LOAD_BUILD_CLASS,LOAD_LOCALS,MAKE_FUNCTION,MATCH_KEYS,MATCH_MAPPING,MATCH_SEQUE"
    "NCE,NOP,POP_EXCEPT,POP_TOP,PUSH_EXC_INFO,PUSH_NULL,RETURN_GENERATOR,RETURN_VALUE,SETUP_ANNOTATIO"
    "NS,STORE_SLICE,STORE_SUBSCR,TO_BOOL,UNARY_INVERT,UNARY_NEGATIVE,UNARY_NOT,WITH_EXCEPT_START,BINA"
    "RY_OP,BUILD_CONST_KEY_MAP,BUILD_LIST,BUILD_MAP,BUILD_SET,BUILD_SLICE,BUILD_STRING,BUILD_TUPLE,CA"
    "LL,CALL_FUNCTION_EX,CALL_INTRINSIC_1,CALL_INTRINSIC_2,CALL_KW,COMPARE_OP,CONTAINS_OP,CONVERT_VAL"
    "UE,COPY,COPY_FREE_VARS,DELETE_ATTR,DELETE_DEREF,DELETE_FAST,DELETE_GLOBAL,DELETE_NAME,DICT_MERGE"
    ",DICT_UPDATE,ENTER_EXECUTOR,EXTENDED_ARG,FOR_ITER,GET_AWAITABLE,IMPORT_FROM,IMPORT_NAME,IS_OP,JU"
    "MP_BACKWARD,JUMP_BACKWARD_NO_INTERRUPT,JUMP_FORWARD,LIST_APPEND,LIST_EXTEND,LOAD_ATTR,LOAD_CONST"
    ",LOAD_DEREF,LOAD_FAST,LOAD_FAST_AND_CLEAR,LOAD_FAST_CHECK,LOAD_FAST_LOAD_FAST,LOAD_FROM_DICT_OR_"
    "DEREF,LOAD_FROM_DICT_OR_GLOBALS,LOAD_GLOBAL,LOAD_NAME,LOAD_SUPER_ATTR,MAKE_CELL,MAP_ADD,MATCH_CL"
    "ASS,POP_JUMP_IF_FALSE,POP_JUMP_IF_NONE,POP_JUMP_IF_NOT_NONE,POP_JUMP_IF_TRUE,RAISE_VARARGS,RERAI"
    "SE,RETURN_CONST,SEND,SET_ADD,SET_FUNCTION_ATTRIBUTE,SET_UPDATE,STORE_ATTR,STORE_DEREF,STORE_FAST"
    ",STORE_FAST_LOAD_FAST,STORE_FAST_STORE_FAST,STORE_GLOBAL,STORE_NAME,SWAP,UNPACK_EX,UNPACK_SEQUEN"
    "CE,YIELD_VALUE,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,RESUME,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,"
    ",,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,INSTRUMENTED_RESUME,INSTRUMENTED_END_FOR,INSTRUMENTED_"
    "END_SEND,INSTRUMENTED_RETURN_VALUE,INSTRUMENTED_RETURN_CONST,INSTRUMENTED_YIELD_VALUE,INSTRUMENT"
    "ED_LOAD_SUPER_ATTR,INSTRUMENTED_FOR_ITER,INSTRUMENTED_CALL,INSTRUMENTED_CALL_KW,INSTRUMENTED_CAL"
    "L_FUNCTION_EX,INSTRUMENTED_INSTRUCTION,INSTRUMENTED_JUMP_FORWARD,INSTRUMENTED_JUMP_BACKWARD,INST"
    "RUMENTED_POP_JUMP_IF_TRUE,INSTRUMENTED_POP_JUMP_IF_FALSE,INSTRUMENTED_POP_JUMP_IF_NONE,INSTRUMEN"
    "TED_POP_JUMP_IF_NOT_NONE,INSTRUMENTED_LINE,,JUMP,JUMP_NO_INTERRUPT,LOAD_CLOSURE,LOAD_METHOD,LOAD"
    "_SUPER_METHOD,LOAD_ZERO_SUPER_ATTR,LOAD_ZERO_SUPER_METHOD,POP_BLOCK,SETUP_CLEANUP,SETUP_FINALLY,"
    "SETUP_WITH,STORE_FAST_MAYBE_NULL"
)
_CACHE_ENTRIES_314 = {'LOAD_GLOBAL': 4, 'BINARY_OP': 5, 'UNPACK_SEQUENCE': 1, 'COMPARE_OP': 1, 'CONTAINS_OP': 1, 'FOR_ITER': 1, 'LOAD_SUPER_ATTR': 1, 'LOAD_ATTR': 9, 'STORE_ATTR': 4, 'CALL': 3, 'CALL_KW': 3, 'STORE_SUBSCR': 1, 'SEND': 1, 'JUMP_BACKWARD': 1, 'TO_BOOL': 3, 'POP_JUMP_IF_TRUE': 1, 'POP_JUMP_IF_FALSE': 1, 'POP_JUMP_IF_NONE': 1, 'POP_JUMP_IF_NOT_NONE': 1}
_CACHE_ENTRIES_313 = {'LOAD_GLOBAL': 4, 'BINARY_OP': 1, 'UNPACK_SEQUENCE': 1, 'COMPARE_OP': 1, 'CONTAINS_OP': 1, 'BINARY_SUBSCR': 1, 'FOR_ITER': 1, 'LOAD_SUPER_ATTR': 1, 'LOAD_ATTR': 9, 'STORE_ATTR': 4, 'CALL': 3, 'STORE_SUBSCR': 1, 'SEND': 1, 'JUMP_BACKWARD': 1, 'TO_BOOL': 3, 'POP_JUMP_IF_TRUE': 1, 'POP_JUMP_IF_FALSE': 1, 'POP_JUMP_IF_NONE': 1, 'POP_JUMP_IF_NOT_NONE': 1}
_NB_OPS_314 = (
    "+", "&", "//", "<<", "@", "*", "%", "|", "**", ">>", "-", "/", "^",
    "+=", "&=", "//=", "<<=", "@=", "*=", "%=", "|=", "**=", ">>=", "-=",
    "/=", "^=", "[]",
)
_NB_OPS_313 = _NB_OPS_314[:-1]  # 3.13 has no BINARY_OP subscript form
_CMP_OPS = ("<", "<=", "==", "!=", ">", ">=")
_COMMON_CONSTANTS_314 = (
    "AssertionError", "NotImplementedError", "tuple", "all", "any",
)
_SPECIAL_METHODS_314 = ("__enter__", "__exit__", "__aenter__", "__aexit__")
_INTRINSIC_1 = (
    "INTRINSIC_1_INVALID", "INTRINSIC_PRINT", "INTRINSIC_IMPORT_STAR",
    "INTRINSIC_STOPITERATION_ERROR", "INTRINSIC_ASYNC_GEN_WRAP",
    "INTRINSIC_UNARY_POSITIVE", "INTRINSIC_LIST_TO_TUPLE",
    "INTRINSIC_TYPEVAR", "INTRINSIC_PARAMSPEC", "INTRINSIC_TYPEVARTUPLE",
    "INTRINSIC_SUBSCRIPT_GENERIC", "INTRINSIC_TYPEALIAS",
)
_INTRINSIC_2 = (
    "INTRINSIC_2_INVALID", "INTRINSIC_PREP_RERAISE_STAR",
    "INTRINSIC_TYPEVAR_WITH_BOUND", "INTRINSIC_TYPEVAR_WITH_CONSTRAINTS",
    "INTRINSIC_SET_FUNCTION_TYPE_PARAMS", "INTRINSIC_SET_TYPEPARAM_DEFAULT",
)
_FUNCTION_ATTR_FLAGS = (
    "defaults", "kwdefaults", "annotations", "closure", "annotate",
)

# Versions whose bytecode this module can decode without host ``dis``.

# Embedded opcode tables (generated from each interpreter's
# dis.opmap, so they cannot drift from the real tables).
# 3.9-3.12 are here so a .pyc of any supported version decodes on
# any host; 3.13/3.14 tables live below with the 3.14 constants.

_OPCODE_NAMES_39 = (
    ",POP_TOP,ROT_TWO,ROT_THREE,DUP_TOP,DUP_TOP_TWO,ROT_FOUR,,,NOP,UNARY_POSITIVE,"
    "UNARY_NEGATIVE,UNARY_NOT,,,UNARY_INVERT,BINARY_MATRIX_MULTIPLY,INPLACE_MATRIX_MULTIPLY,,"
    "BINARY_POWER,BINARY_MULTIPLY,,BINARY_MODULO,BINARY_ADD,BINARY_SUBTRACT,BINARY_SUBSCR,"
    "BINARY_FLOOR_DIVIDE,BINARY_TRUE_DIVIDE,INPLACE_FLOOR_DIVIDE,INPLACE_TRUE_DIVIDE,,,,,,,,,"
    ",,,,,,,,,,RERAISE,WITH_EXCEPT_START,GET_AITER,GET_ANEXT,BEFORE_ASYNC_WITH,,"
    "END_ASYNC_FOR,INPLACE_ADD,INPLACE_SUBTRACT,INPLACE_MULTIPLY,,INPLACE_MODULO,"
    "STORE_SUBSCR,DELETE_SUBSCR,BINARY_LSHIFT,BINARY_RSHIFT,BINARY_AND,BINARY_XOR,BINARY_OR,"
    "INPLACE_POWER,GET_ITER,GET_YIELD_FROM_ITER,PRINT_EXPR,LOAD_BUILD_CLASS,YIELD_FROM,"
    "GET_AWAITABLE,LOAD_ASSERTION_ERROR,INPLACE_LSHIFT,INPLACE_RSHIFT,INPLACE_AND,"
    "INPLACE_XOR,INPLACE_OR,,,LIST_TO_TUPLE,RETURN_VALUE,IMPORT_STAR,SETUP_ANNOTATIONS,"
    "YIELD_VALUE,POP_BLOCK,,POP_EXCEPT,STORE_NAME,DELETE_NAME,UNPACK_SEQUENCE,FOR_ITER,"
    "UNPACK_EX,STORE_ATTR,DELETE_ATTR,STORE_GLOBAL,DELETE_GLOBAL,,LOAD_CONST,LOAD_NAME,"
    "BUILD_TUPLE,BUILD_LIST,BUILD_SET,BUILD_MAP,LOAD_ATTR,COMPARE_OP,IMPORT_NAME,IMPORT_FROM,"
    "JUMP_FORWARD,JUMP_IF_FALSE_OR_POP,JUMP_IF_TRUE_OR_POP,JUMP_ABSOLUTE,POP_JUMP_IF_FALSE,"
    "POP_JUMP_IF_TRUE,LOAD_GLOBAL,IS_OP,CONTAINS_OP,,,JUMP_IF_NOT_EXC_MATCH,SETUP_FINALLY,,"
    "LOAD_FAST,STORE_FAST,DELETE_FAST,,,,RAISE_VARARGS,CALL_FUNCTION,MAKE_FUNCTION,"
    "BUILD_SLICE,,LOAD_CLOSURE,LOAD_DEREF,STORE_DEREF,DELETE_DEREF,,,CALL_FUNCTION_KW,"
    "CALL_FUNCTION_EX,SETUP_WITH,EXTENDED_ARG,LIST_APPEND,SET_ADD,MAP_ADD,LOAD_CLASSDEREF,,,,"
    ",,SETUP_ASYNC_WITH,FORMAT_VALUE,BUILD_CONST_KEY_MAP,BUILD_STRING,,,LOAD_METHOD,"
    "CALL_METHOD,LIST_EXTEND,SET_UPDATE,DICT_MERGE,DICT_UPDATE,"
)

_OPCODE_NAMES_310 = (
    ",POP_TOP,ROT_TWO,ROT_THREE,DUP_TOP,DUP_TOP_TWO,ROT_FOUR,,,NOP,UNARY_POSITIVE,"
    "UNARY_NEGATIVE,UNARY_NOT,,,UNARY_INVERT,BINARY_MATRIX_MULTIPLY,INPLACE_MATRIX_MULTIPLY,,"
    "BINARY_POWER,BINARY_MULTIPLY,,BINARY_MODULO,BINARY_ADD,BINARY_SUBTRACT,BINARY_SUBSCR,"
    "BINARY_FLOOR_DIVIDE,BINARY_TRUE_DIVIDE,INPLACE_FLOOR_DIVIDE,INPLACE_TRUE_DIVIDE,GET_LEN,"
    "MATCH_MAPPING,MATCH_SEQUENCE,MATCH_KEYS,COPY_DICT_WITHOUT_KEYS,,,,,,,,,,,,,,,"
    "WITH_EXCEPT_START,GET_AITER,GET_ANEXT,BEFORE_ASYNC_WITH,,END_ASYNC_FOR,INPLACE_ADD,"
    "INPLACE_SUBTRACT,INPLACE_MULTIPLY,,INPLACE_MODULO,STORE_SUBSCR,DELETE_SUBSCR,"
    "BINARY_LSHIFT,BINARY_RSHIFT,BINARY_AND,BINARY_XOR,BINARY_OR,INPLACE_POWER,GET_ITER,"
    "GET_YIELD_FROM_ITER,PRINT_EXPR,LOAD_BUILD_CLASS,YIELD_FROM,GET_AWAITABLE,"
    "LOAD_ASSERTION_ERROR,INPLACE_LSHIFT,INPLACE_RSHIFT,INPLACE_AND,INPLACE_XOR,INPLACE_OR,,,"
    "LIST_TO_TUPLE,RETURN_VALUE,IMPORT_STAR,SETUP_ANNOTATIONS,YIELD_VALUE,POP_BLOCK,,"
    "POP_EXCEPT,STORE_NAME,DELETE_NAME,UNPACK_SEQUENCE,FOR_ITER,UNPACK_EX,STORE_ATTR,"
    "DELETE_ATTR,STORE_GLOBAL,DELETE_GLOBAL,ROT_N,LOAD_CONST,LOAD_NAME,BUILD_TUPLE,"
    "BUILD_LIST,BUILD_SET,BUILD_MAP,LOAD_ATTR,COMPARE_OP,IMPORT_NAME,IMPORT_FROM,"
    "JUMP_FORWARD,JUMP_IF_FALSE_OR_POP,JUMP_IF_TRUE_OR_POP,JUMP_ABSOLUTE,POP_JUMP_IF_FALSE,"
    "POP_JUMP_IF_TRUE,LOAD_GLOBAL,IS_OP,CONTAINS_OP,RERAISE,,JUMP_IF_NOT_EXC_MATCH,"
    "SETUP_FINALLY,,LOAD_FAST,STORE_FAST,DELETE_FAST,,,GEN_START,RAISE_VARARGS,CALL_FUNCTION,"
    "MAKE_FUNCTION,BUILD_SLICE,,LOAD_CLOSURE,LOAD_DEREF,STORE_DEREF,DELETE_DEREF,,,"
    "CALL_FUNCTION_KW,CALL_FUNCTION_EX,SETUP_WITH,EXTENDED_ARG,LIST_APPEND,SET_ADD,MAP_ADD,"
    "LOAD_CLASSDEREF,,,,MATCH_CLASS,,SETUP_ASYNC_WITH,FORMAT_VALUE,BUILD_CONST_KEY_MAP,"
    "BUILD_STRING,,,LOAD_METHOD,CALL_METHOD,LIST_EXTEND,SET_UPDATE,DICT_MERGE,DICT_UPDATE,"
)

_OPCODE_NAMES_311 = (
    "CACHE,POP_TOP,PUSH_NULL,,,,,,,NOP,UNARY_POSITIVE,UNARY_NEGATIVE,UNARY_NOT,,,"
    "UNARY_INVERT,,,,,,,,,,BINARY_SUBSCR,,,,,GET_LEN,MATCH_MAPPING,MATCH_SEQUENCE,MATCH_KEYS,"
    ",PUSH_EXC_INFO,CHECK_EXC_MATCH,CHECK_EG_MATCH,,,,,,,,,,,,WITH_EXCEPT_START,GET_AITER,"
    "GET_ANEXT,BEFORE_ASYNC_WITH,BEFORE_WITH,END_ASYNC_FOR,,,,,,STORE_SUBSCR,DELETE_SUBSCR,,,"
    ",,,,GET_ITER,GET_YIELD_FROM_ITER,PRINT_EXPR,LOAD_BUILD_CLASS,,,LOAD_ASSERTION_ERROR,"
    "RETURN_GENERATOR,,,,,,,LIST_TO_TUPLE,RETURN_VALUE,IMPORT_STAR,SETUP_ANNOTATIONS,"
    "YIELD_VALUE,ASYNC_GEN_WRAP,PREP_RERAISE_STAR,POP_EXCEPT,STORE_NAME,DELETE_NAME,"
    "UNPACK_SEQUENCE,FOR_ITER,UNPACK_EX,STORE_ATTR,DELETE_ATTR,STORE_GLOBAL,DELETE_GLOBAL,"
    "SWAP,LOAD_CONST,LOAD_NAME,BUILD_TUPLE,BUILD_LIST,BUILD_SET,BUILD_MAP,LOAD_ATTR,"
    "COMPARE_OP,IMPORT_NAME,IMPORT_FROM,JUMP_FORWARD,JUMP_IF_FALSE_OR_POP,"
    "JUMP_IF_TRUE_OR_POP,,POP_JUMP_FORWARD_IF_FALSE,POP_JUMP_FORWARD_IF_TRUE,LOAD_GLOBAL,"
    "IS_OP,CONTAINS_OP,RERAISE,COPY,,BINARY_OP,SEND,LOAD_FAST,STORE_FAST,DELETE_FAST,,"
    "POP_JUMP_FORWARD_IF_NOT_NONE,POP_JUMP_FORWARD_IF_NONE,RAISE_VARARGS,GET_AWAITABLE,"
    "MAKE_FUNCTION,BUILD_SLICE,JUMP_BACKWARD_NO_INTERRUPT,MAKE_CELL,LOAD_CLOSURE,LOAD_DEREF,"
    "STORE_DEREF,DELETE_DEREF,JUMP_BACKWARD,,CALL_FUNCTION_EX,,EXTENDED_ARG,LIST_APPEND,"
    "SET_ADD,MAP_ADD,LOAD_CLASSDEREF,COPY_FREE_VARS,,RESUME,MATCH_CLASS,,,FORMAT_VALUE,"
    "BUILD_CONST_KEY_MAP,BUILD_STRING,,,LOAD_METHOD,,LIST_EXTEND,SET_UPDATE,DICT_MERGE,"
    "DICT_UPDATE,PRECALL,,,,,CALL,KW_NAMES,POP_JUMP_BACKWARD_IF_NOT_NONE,"
    "POP_JUMP_BACKWARD_IF_NONE,POP_JUMP_BACKWARD_IF_FALSE,POP_JUMP_BACKWARD_IF_TRUE,"
)

_OPCODE_NAMES_312 = (
    "CACHE,POP_TOP,PUSH_NULL,INTERPRETER_EXIT,END_FOR,END_SEND,,,,NOP,,UNARY_NEGATIVE,"
    "UNARY_NOT,,,UNARY_INVERT,,RESERVED,,,,,,,,BINARY_SUBSCR,BINARY_SLICE,STORE_SLICE,,,"
    "GET_LEN,MATCH_MAPPING,MATCH_SEQUENCE,MATCH_KEYS,,PUSH_EXC_INFO,CHECK_EXC_MATCH,"
    "CHECK_EG_MATCH,,,,,,,,,,,,WITH_EXCEPT_START,GET_AITER,GET_ANEXT,BEFORE_ASYNC_WITH,"
    "BEFORE_WITH,END_ASYNC_FOR,CLEANUP_THROW,,,,,STORE_SUBSCR,DELETE_SUBSCR,,,,,,,GET_ITER,"
    "GET_YIELD_FROM_ITER,,LOAD_BUILD_CLASS,,,LOAD_ASSERTION_ERROR,RETURN_GENERATOR,,,,,,,,"
    "RETURN_VALUE,,SETUP_ANNOTATIONS,,LOAD_LOCALS,,POP_EXCEPT,STORE_NAME,DELETE_NAME,"
    "UNPACK_SEQUENCE,FOR_ITER,UNPACK_EX,STORE_ATTR,DELETE_ATTR,STORE_GLOBAL,DELETE_GLOBAL,"
    "SWAP,LOAD_CONST,LOAD_NAME,BUILD_TUPLE,BUILD_LIST,BUILD_SET,BUILD_MAP,LOAD_ATTR,"
    "COMPARE_OP,IMPORT_NAME,IMPORT_FROM,JUMP_FORWARD,,,,POP_JUMP_IF_FALSE,POP_JUMP_IF_TRUE,"
    "LOAD_GLOBAL,IS_OP,CONTAINS_OP,RERAISE,COPY,RETURN_CONST,BINARY_OP,SEND,LOAD_FAST,"
    "STORE_FAST,DELETE_FAST,LOAD_FAST_CHECK,POP_JUMP_IF_NOT_NONE,POP_JUMP_IF_NONE,"
    "RAISE_VARARGS,GET_AWAITABLE,MAKE_FUNCTION,BUILD_SLICE,JUMP_BACKWARD_NO_INTERRUPT,"
    "MAKE_CELL,LOAD_CLOSURE,LOAD_DEREF,STORE_DEREF,DELETE_DEREF,JUMP_BACKWARD,"
    "LOAD_SUPER_ATTR,CALL_FUNCTION_EX,LOAD_FAST_AND_CLEAR,EXTENDED_ARG,LIST_APPEND,SET_ADD,"
    "MAP_ADD,,COPY_FREE_VARS,YIELD_VALUE,RESUME,MATCH_CLASS,,,FORMAT_VALUE,"
    "BUILD_CONST_KEY_MAP,BUILD_STRING,,,,,LIST_EXTEND,SET_UPDATE,DICT_MERGE,DICT_UPDATE,,,,,,"
    "CALL,KW_NAMES,CALL_INTRINSIC_1,CALL_INTRINSIC_2,LOAD_FROM_DICT_OR_GLOBALS,"
    "LOAD_FROM_DICT_OR_DEREF,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,"
    "INSTRUMENTED_LOAD_SUPER_ATTR,INSTRUMENTED_POP_JUMP_IF_NONE,"
    "INSTRUMENTED_POP_JUMP_IF_NOT_NONE,INSTRUMENTED_RESUME,INSTRUMENTED_CALL,"
    "INSTRUMENTED_RETURN_VALUE,INSTRUMENTED_YIELD_VALUE,INSTRUMENTED_CALL_FUNCTION_EX,"
    "INSTRUMENTED_JUMP_FORWARD,INSTRUMENTED_JUMP_BACKWARD,INSTRUMENTED_RETURN_CONST,"
    "INSTRUMENTED_FOR_ITER,INSTRUMENTED_POP_JUMP_IF_FALSE,INSTRUMENTED_POP_JUMP_IF_TRUE,"
    "INSTRUMENTED_END_FOR,INSTRUMENTED_END_SEND,INSTRUMENTED_INSTRUCTION,INSTRUMENTED_LINE,,"
    "SETUP_FINALLY,SETUP_CLEANUP,SETUP_WITH,POP_BLOCK,JUMP,JUMP_NO_INTERRUPT,LOAD_METHOD,"
    "LOAD_SUPER_METHOD,LOAD_ZERO_SUPER_METHOD,LOAD_ZERO_SUPER_ATTR,STORE_FAST_MAYBE_NULL,"
)

_CACHE_ENTRIES_311 = {'BINARY_SUBSCR': 4, 'STORE_SUBSCR': 1, 'UNPACK_SEQUENCE': 1, 'STORE_ATTR': 4, 'LOAD_ATTR': 4, 'COMPARE_OP': 2, 'LOAD_GLOBAL': 5, 'BINARY_OP': 1, 'LOAD_METHOD': 10, 'PRECALL': 1, 'CALL': 4}
_CACHE_ENTRIES_312 = {'BINARY_SUBSCR': 1, 'STORE_SUBSCR': 1, 'UNPACK_SEQUENCE': 1, 'FOR_ITER': 1, 'STORE_ATTR': 4, 'LOAD_ATTR': 9, 'COMPARE_OP': 1, 'LOAD_GLOBAL': 4, 'BINARY_OP': 1, 'SEND': 1, 'LOAD_SUPER_ATTR': 1, 'CALL': 3}

_CACHE_ENTRIES_NONE: Dict[str, int] = {}

_CACHE_ENTRIES_NONE: Dict[str, int] = {}

_OPCODE_TABLES = {
    (3, 9): (_OPCODE_NAMES_39, _CACHE_ENTRIES_NONE),
    (3, 10): (_OPCODE_NAMES_310, _CACHE_ENTRIES_NONE),
    (3, 11): (_OPCODE_NAMES_311, _CACHE_ENTRIES_311),
    (3, 12): (_OPCODE_NAMES_312, _CACHE_ENTRIES_312),
}

CROSS_VERSION_DECODABLE = (
    (3, 9), (3, 10), (3, 11), (3, 12), (3, 13), (3, 14),
)


@dataclass(frozen=True)
class DecodedInstruction:
    """Minimal stand-in for ``dis.Instruction`` (fields the builder uses)."""

    opname: str
    arg: Optional[int]
    argval: Any
    argrepr: str
    offset: int


def _localsplus_names(code: CodeType) -> Tuple[str, ...]:
    """Local variable names in localsplus index order.

    CPython lays out localsplus as varnames, then cell variables that
    are not already varnames, then free variables; LOAD_FAST*/LOAD_DEREF
    style opargs index into that combined tuple.
    """
    raw = getattr(code, "co_localsplusnames", None)
    if raw:
        return tuple(raw)
    varnames = tuple(getattr(code, "co_varnames", ()) or ())
    cellvars = tuple(getattr(code, "co_cellvars", ()) or ())
    freevars = tuple(getattr(code, "co_freevars", ()) or ())
    extra_cells = tuple(name for name in cellvars if name not in varnames)
    return varnames + extra_cells + freevars


def _decoded_arg(
    code: Any, opname: str, arg: int, version: Tuple[int, int]
) -> Tuple[Any, str]:
    """Resolve (argval, argrepr) the way the target version's dis does."""
    consts = code.co_consts
    names = code.co_names
    localsplus = _localsplus_names(code)

    def _at(seq: Sequence[Any], index: int) -> Any:
        if 0 <= index < len(seq):
            return seq[index]
        raise ValueError(
            f"bytecode_arg_out_of_range: {opname} index {index} "
            f"for {len(seq)} entries in Python {version[0]}.{version[1]} code"
        )

    if opname == "LOAD_CONST" or opname == "RETURN_CONST":
        value = _at(consts, arg)
        return value, safe_repr(value)
    if opname in {
        "LOAD_NAME", "STORE_NAME", "DELETE_NAME", "IMPORT_NAME",
        "IMPORT_FROM", "STORE_ATTR", "DELETE_ATTR", "STORE_GLOBAL",
        "DELETE_GLOBAL", "LOAD_FROM_DICT_OR_GLOBALS",
    }:
        value = _at(names, arg)
        return value, safe_str(value)
    # 3.11 gave LOAD_GLOBAL a push-NULL flag bit, 3.12 gave LOAD_ATTR a
    # method flag bit; before that the arg is a plain name index.
    if opname == "LOAD_GLOBAL" and version >= (3, 11):
        value = _at(names, arg >> 1)
        return value, safe_str(value) + (" + NULL" if arg & 1 else "")
    if opname in {"LOAD_ATTR", "LOAD_METHOD"} and version >= (3, 12):
        value = _at(names, arg >> 1)
        suffix = " + NULL|self" if arg & 1 else ""
        return value, safe_str(value) + suffix
    if opname in {"LOAD_GLOBAL", "LOAD_ATTR", "LOAD_METHOD",
                  "LOAD_ZERO_SUPER_ATTR", "LOAD_ZERO_SUPER_METHOD",
                  "LOAD_SUPER_METHOD"}:
        value = _at(names, arg)
        return value, safe_str(value)
    if opname == "LOAD_SUPER_ATTR":
        # Name index is arg >> 2; bit 0 is the push-NULL/self flag.
        value = _at(names, arg >> 2)
        suffix = " + NULL|self" if arg & 1 else ""
        return value, safe_str(value) + suffix
    if opname in {
        "LOAD_FAST", "STORE_FAST", "DELETE_FAST", "LOAD_FAST_AND_CLEAR",
        "LOAD_FAST_CHECK", "LOAD_FAST_BORROW", "STORE_FAST_MAYBE_NULL",
        "LOAD_DEREF", "STORE_DEREF", "DELETE_DEREF", "LOAD_CLOSURE",
        "MAKE_CELL", "LOAD_CLASSDEREF", "LOAD_FROM_DICT_OR_DEREF",
    }:
        index = arg
        if version < (3, 11) and opname not in {
                "LOAD_FAST", "STORE_FAST", "DELETE_FAST"}:
            # Before 3.11 the deref opargs index cellvars+freevars,
            # which the reader stores after the varnames.
            index = getattr(code, "co_nlocals", 0) + arg
        value = _at(localsplus, index)
        return value, safe_str(value)
    if opname in {
        "LOAD_FAST_LOAD_FAST", "LOAD_FAST_BORROW_LOAD_FAST_BORROW",
        "STORE_FAST_LOAD_FAST", "STORE_FAST_STORE_FAST",
    }:
        pair = (_at(localsplus, arg >> 4), _at(localsplus, arg & 0xF))
        return pair, f"{pair[0]}, {pair[1]}"
    if opname == "LOAD_SMALL_INT":
        return arg, ""
    if opname == "COMPARE_OP":
        # Measured against each interpreter: 3.12 packs the index in
        # arg >> 4, 3.13/3.14 in arg >> 5 (bit 4 stays the "produce
        # bool" flag), and 3.9-3.11 use a plain index into cmp_op.
        if version == (3, 12):
            index = arg >> 4
        elif version >= (3, 13):
            index = arg >> 5
        else:
            index = arg
        value = _at(_CMP_OPS, index)
        return value, f"bool({value})" if arg & 16 else value
    if opname == "BINARY_OP":
        ops = _NB_OPS_314 if version >= (3, 14) else _NB_OPS_313
        return arg, _at(ops, arg)
    if opname == "LOAD_COMMON_CONSTANT":
        return arg, _at(_COMMON_CONSTANTS_314, arg)
    if opname == "LOAD_SPECIAL":
        return arg, _at(_SPECIAL_METHODS_314, arg)
    if opname == "CALL_INTRINSIC_1":
        return arg, _at(_INTRINSIC_1, arg)
    if opname == "CALL_INTRINSIC_2":
        return arg, _at(_INTRINSIC_2, arg)
    if opname == "SET_FUNCTION_ATTRIBUTE":
        flags = ", ".join(
            name for i, name in enumerate(_FUNCTION_ATTR_FLAGS)
            if arg & (1 << i)
        )
        return arg, flags
    if opname == "CONVERT_VALUE":
        return arg, _at(("", "str", "repr", "ascii"), arg)
    if opname == "IS_OP":
        return arg, "is not" if arg else "is"
    if opname == "CONTAINS_OP":
        return arg, "not in" if arg else "in"
    return arg, ""


def decode_instructions(
    code: Any, version: Tuple[int, int]
) -> List[DecodedInstruction]:
    """Decode 3.9-3.14 wordcode without the host ``dis`` module.

    Inline cache units (opcode CACHE) are skipped; EXTENDED_ARG is
    folded into the following instruction's arg.  Unknown/reserved
    opcodes raise a named ``ValueError`` instead of being guessed at.
    """
    if version == (3, 14):
        names = _OPCODE_NAMES_314.split(",")
        cache_entries = _CACHE_ENTRIES_314
    elif version == (3, 13):
        names = _OPCODE_NAMES_313.split(",")
        cache_entries = _CACHE_ENTRIES_313
    elif version in _OPCODE_TABLES:
        names, cache_entries = _OPCODE_TABLES[version]
        names = names.split(",")
    else:
        raise ValueError(
            f"bytecode_version_not_decodable: Python "
            f"{version[0]}.{version[1]} (tables embedded for 3.9-3.14)"
        )
    raw = code.co_code
    instructions: List[DecodedInstruction] = []
    extended = 0
    # Inline-cache layout check: each instruction must be followed by
    # exactly its version's cache-unit count.  This makes decoding
    # bytecode of the wrong version fail loudly instead of silently
    # producing plausible-looking garbage.
    expected_cache = 0
    seen_cache = 0
    last_opname = ""
    for offset in range(0, len(raw) - 1, 2):
        opcode_byte, arg_byte = raw[offset], raw[offset + 1]
        if opcode_byte == 0:  # CACHE inline-cache unit
            seen_cache += 1
            continue
        if seen_cache != expected_cache:
            raise ValueError(
                f"bytecode_cache_layout_mismatch: {last_opname} followed "
                f"by {seen_cache} cache units, expected {expected_cache} "
                f"for Python {version[0]}.{version[1]}"
            )
        seen_cache = 0
        expected_cache = 0
        opname = names[opcode_byte] if opcode_byte < len(names) else ""
        if not opname or opname == "RESERVED":
            raise ValueError(
                f"bytecode_unknown_opcode: {opcode_byte} at offset "
                f"{offset} in Python {version[0]}.{version[1]} code"
            )
        if opname == "EXTENDED_ARG":
            extended = (extended | arg_byte) << 8
            continue
        arg = extended | arg_byte
        extended = 0
        argval, argrepr = _decoded_arg(code, opname, arg, version)
        if "JUMP" in opname or opname in ("FOR_ITER", "SEND") or \
                opname.startswith("SETUP_"):
            # Jump args changed shape three times: before 3.11 the
            # conditional jumps are absolute while JUMP_FORWARD,
            # FOR_ITER and SETUP_* are relative deltas (bytes on 3.9,
            # code units on 3.10); 3.11+ counts code units relative
            # to the next instruction for every jump.  Resolve the
            # absolute target here so block reconstruction and the
            # CFG see one target space.
            relative = opname in (
                "JUMP_FORWARD", "JUMP_BACKWARD", "FOR_ITER", "SEND",
                "SETUP_FINALLY", "SETUP_WITH", "SETUP_EXCEPT",
                "SETUP_CLEANUP", "SETUP_ASYNC_WITH")
            if version == (3, 9):
                target = offset + 2 + arg if relative else arg
            elif version < (3, 11):
                target = offset + 2 + 2 * arg if relative else 2 * arg
            else:
                # The relative base is the instruction *after its
                # inline caches*: without the cache units every target
                # lands short by 2 bytes per cache entry.
                base = offset + 2 + 2 * cache_entries.get(opname, 0)
                if "BACKWARD" in opname:
                    target = base - 2 * arg
                else:
                    target = base + 2 * arg
            argval, argrepr = target, "to %d" % target
        instructions.append(
            DecodedInstruction(opname, arg, argval, argrepr, offset)
        )
        expected_cache = cache_entries.get(opname, 0)
        last_opname = opname
    if seen_cache != expected_cache:
        raise ValueError(
            f"bytecode_cache_layout_mismatch: {last_opname} followed "
            f"by {seen_cache} cache units, expected {expected_cache} "
            f"for Python {version[0]}.{version[1]}"
        )
    return instructions


def _read_exc_varint(data: bytes, pos: int):
    """One exception-table varint: 6 payload bits per byte, bit 6 = more."""
    if pos >= len(data):
        raise ValueError("exceptiontable_truncated: at offset %d" % pos)
    byte = data[pos]
    pos += 1
    value = byte & 0x3F
    while byte & 0x40:
        if pos >= len(data):
            raise ValueError("exceptiontable_truncated: at offset %d" % pos)
        byte = data[pos]
        pos += 1
        value = (value << 6) | (byte & 0x3F)
    return value, pos


def decode_exception_table(table) -> List[Dict[str, Any]]:
    """Decode ``co_exceptiontable`` into protected ranges.

    Each entry is ``{"start", "end", "target", "depth", "lasti"}`` in
    bytecode offsets, the same fields CPython's
    ``dis.Bytecode(...).exception_entries`` exposes.  An empty table
    (or one this build cannot read) yields ``[]``: callers must treat
    that as "no exception regions known", never as "no handlers".
    """
    if not isinstance(table, (bytes, bytearray)) or not table:
        return []
    entries: List[Dict[str, Any]] = []
    pos = 0
    try:
        while pos < len(table):
            start, pos = _read_exc_varint(table, pos)
            length, pos = _read_exc_varint(table, pos)
            target, pos = _read_exc_varint(table, pos)
            depth_lasti, pos = _read_exc_varint(table, pos)
            start *= 2
            length *= 2
            entries.append({
                "start": start,
                "end": start + length,
                "target": target * 2,
                "depth": depth_lasti >> 1,
                "lasti": bool(depth_lasti & 1),
            })
    except ValueError:
        return entries
    return entries


def exception_regions(code) -> List[Dict[str, Any]]:
    """Protected ranges of a code object, or [] when it has none."""
    return decode_exception_table(getattr(code, "co_exceptiontable", b""))


@dataclass
class CodeLike:
    """Code-object stand-in produced by the cross-version marshal reader.

    Carries exactly the attributes this decompiler reads from a real
    ``types.CodeType``.  ``co_localsplusnames`` preserves the raw
    localsplus order from the marshal stream, which is the index space
    LOAD_FAST*/LOAD_DEREF opargs use.
    """

    co_argcount: int = 0
    co_posonlyargcount: int = 0
    co_kwonlyargcount: int = 0
    co_stacksize: int = 0
    co_flags: int = 0
    co_code: bytes = b""
    co_consts: Tuple[Any, ...] = ()
    co_names: Tuple[str, ...] = ()
    co_localsplusnames: Tuple[str, ...] = ()
    co_localspluskinds: bytes = b""
    co_filename: str = ""
    co_name: str = ""
    co_qualname: str = ""
    co_firstlineno: int = 0
    co_nlocals: int = 0
    co_exceptiontable: bytes = b""
    marshal_version: Optional[Tuple[int, int]] = None

    @property
    def co_varnames(self) -> Tuple[str, ...]:
        # Kind bits: 0x20 local, 0x40 cell, 0x80 free (combined for
        # locals that are also cells).
        return tuple(
            name
            for name, kind in zip(
                self.co_localsplusnames, self.co_localspluskinds
            )
            if kind & 0x20
        )

    @property
    def co_cellvars(self) -> Tuple[str, ...]:
        return tuple(
            name
            for name, kind in zip(
                self.co_localsplusnames, self.co_localspluskinds
            )
            if kind & 0x40
        )

    @property
    def co_freevars(self) -> Tuple[str, ...]:
        return tuple(
            name
            for name, kind in zip(
                self.co_localsplusnames, self.co_localspluskinds
            )
            if kind & 0x80
        )


def _is_code_like(value: Any) -> bool:
    return isinstance(value, (CodeType, CodeLike))


class _MarshalReader:
    """Minimal marshal reader for cross-version code objects.

    Host ``marshal.loads`` garbles foreign-version code objects (the
    bytecode it returns is neither the original nor a valid host
    translation), so 3.13/3.14 payloads on a mismatched host are read
    here directly from the marshal stream, preserving ``co_code``
    verbatim for :func:`decode_instructions`.
    """

    _NULL = object()

    def __init__(self, data: bytes, version=None):
        self._data = data
        self._pos = 0
        self._refs: List[Any] = []
        self._depth = 0
        # Layout of a marshalled code object changed in 3.11; without
        # the target version a 3.9/3.10 payload cannot be read at all.
        self._version = version

    def read(self) -> Any:
        return self._read_object()

    def _read_bytes(self, count: int) -> bytes:
        if count < 0 or self._pos + count > len(self._data):
            raise ValueError(
                "marshal_truncated: need %d bytes at offset %d of %d"
                % (count, self._pos, len(self._data))
            )
        chunk = self._data[self._pos : self._pos + count]
        self._pos += count
        return chunk

    def _read_byte(self) -> int:
        return self._read_bytes(1)[0]

    def _read_int32(self) -> int:
        return int.from_bytes(self._read_bytes(4), "little", signed=True)

    def _read_object(self) -> Any:
        self._depth += 1
        if self._depth > 200:
            raise ValueError("marshal_nesting_too_deep: over 200 levels")
        try:
            return self._read_object_inner()
        finally:
            self._depth -= 1

    def _read_object_inner(self) -> Any:
        type_byte = self._read_byte()
        flag_ref = bool(type_byte & 0x80)
        type_code = chr(type_byte & 0x7F)
        ref_index: Optional[int] = None
        if flag_ref:
            ref_index = len(self._refs)
            self._refs.append(None)
        value = self._read_typed(type_code)
        if ref_index is not None:
            self._refs[ref_index] = value
        return value

    def _read_typed(self, type_code: str) -> Any:
        if type_code == "0":
            return self._NULL
        if type_code == "N":
            return None
        if type_code == "F":
            return False
        if type_code == "T":
            return True
        if type_code == "S":
            return StopIteration
        if type_code == ".":
            return Ellipsis
        if type_code == "i":
            return self._read_int32()
        if type_code == "I":
            return int.from_bytes(
                self._read_bytes(8), "little", signed=True
            )
        if type_code == "l":
            ndigits = self._read_int32()
            sign = -1 if ndigits < 0 else 1
            result = 0
            for i in range(abs(ndigits)):
                digit = int.from_bytes(self._read_bytes(2), "little")
                result |= digit << (15 * i)
            return sign * result
        if type_code == "f":
            length = self._read_byte()
            return float(self._read_bytes(length).decode("ascii"))
        if type_code == "g":
            import struct

            return struct.unpack("<d", self._read_bytes(8))[0]
        if type_code == "x":
            real_len = self._read_byte()
            real = float(self._read_bytes(real_len).decode("ascii"))
            imag_len = self._read_byte()
            imag = float(self._read_bytes(imag_len).decode("ascii"))
            return complex(real, imag)
        if type_code == "y":
            import struct

            real, imag = struct.unpack("<dd", self._read_bytes(16))
            return complex(real, imag)
        if type_code == "s":
            return self._read_bytes(self._read_int32())
        if type_code in ("t", "u", "a", "A"):
            return self._read_bytes(self._read_int32()).decode(
                "utf-8", errors="surrogateescape"
            )
        if type_code in ("z", "Z"):
            return self._read_bytes(self._read_byte()).decode(
                "utf-8", errors="surrogateescape"
            )
        if type_code == "(":
            count = self._read_int32()
            if count < 0 or count > len(self._data) - self._pos:
                raise ValueError(
                    "marshal_bad_tuple_count: %d" % count
                )
            return tuple(
                self._read_object() for _ in range(count)
            )
        if type_code == ")":
            return tuple(
                self._read_object() for _ in range(self._read_byte())
            )
        if type_code == "[":
            count = self._read_int32()
            if count < 0 or count > len(self._data) - self._pos:
                raise ValueError("marshal_bad_list_count: %d" % count)
            return [
                self._read_object() for _ in range(count)
            ]
        if type_code == "{":
            result = {}
            while True:
                key = self._read_object()
                if key is self._NULL:
                    return result
                result[key] = self._read_object()
        if type_code in ("<", ">"):
            count = self._read_int32()
            if count < 0 or count > len(self._data) - self._pos:
                raise ValueError("marshal_bad_set_count: %d" % count)
            items = [
                self._read_object() for _ in range(count)
            ]
            return set(items) if type_code == "<" else frozenset(items)
        if type_code == ":":
            # Slice constant (marshal type added for 3.14 consts;
            # items[0:2] carries a slice object in co_consts).
            start = self._read_object()
            stop = self._read_object()
            step = self._read_object()
            return slice(start, stop, step)
        if type_code == "r":
            index = self._read_int32()
            if not 0 <= index < len(self._refs):
                raise ValueError(
                    "marshal_bad_ref: index %d of %d refs"
                    % (index, len(self._refs))
                )
            return self._refs[index]
        if type_code == "c":
            return self._read_code()
        raise ValueError(
            "marshal_unknown_type: %r at offset %d"
            % (type_code, self._pos - 1)
        )

    def _read_code(self) -> CodeLike:
        """Read one marshalled code object for the target version.

        CPython 3.11 replaced varnames/freevars/cellvars with a single
        localsplus array and added qualname + exceptiontable, so the
        field order differs from 3.9/3.10 and both are handled here.
        """
        code = CodeLike()
        version = self._version or (3, 11)
        code.marshal_version = version
        code.co_argcount = self._read_int32()
        code.co_posonlyargcount = self._read_int32()
        code.co_kwonlyargcount = self._read_int32()
        if version >= (3, 11):
            code.co_stacksize = self._read_int32()
            code.co_flags = self._read_int32()
            code.co_code = self._read_object()
            code.co_consts = self._read_object()
            code.co_names = self._read_object()
            code.co_localsplusnames = self._read_object()
            code.co_localspluskinds = self._read_object()
            code.co_filename = self._read_object()
            code.co_name = self._read_object()
            code.co_qualname = self._read_object()
            code.co_firstlineno = self._read_int32()
            self._read_object()  # linetable
            table = self._read_object()
            if isinstance(table, (bytes, bytearray)):
                # Kept: exception regions are how try/except/finally
                # is encoded from 3.11 on.
                code.co_exceptiontable = bytes(table)
            return code
        code.co_nlocals = self._read_int32()
        code.co_stacksize = self._read_int32()
        code.co_flags = self._read_int32()
        code.co_code = self._read_object()
        code.co_consts = self._read_object()
        code.co_names = self._read_object()
        varnames = self._read_object() or ()
        freevars = self._read_object() or ()
        cellvars = self._read_object() or ()
        code.co_filename = self._read_object()
        code.co_name = self._read_object()
        code.co_qualname = code.co_name
        code.co_firstlineno = self._read_int32()
        self._read_object()  # lnotab (3.9) / linetable (3.10)
        # One index space for both fast and deref opargs: varnames
        # first (LOAD_FAST), then cells+free (LOAD_DEREF, offset by
        # co_nlocals).
        code.co_localsplusnames = tuple(varnames) + tuple(cellvars) \
            + tuple(freevars)
        kinds = bytearray()
        for _ in varnames:
            kinds.append(0x20)
        for _ in cellvars:
            kinds.append(0x40)
        for _ in freevars:
            kinds.append(0x80)
        code.co_localspluskinds = bytes(kinds)
        return code


def parse_marshal_code(data: bytes, version=None) -> CodeLike:
    """Parse a marshal payload holding one code object (any host)."""
    value = _MarshalReader(data, version).read()
    if not isinstance(value, CodeLike):
        raise ValueError(
            "marshal_not_code_object: got %s" % type(value).__name__
        )
    return value


def _walk_code_objects(code: Any) -> Iterable[Any]:
    yield code
    for const in getattr(code, "co_consts", ()) or ():
        if _is_code_like(const):
            yield from _walk_code_objects(const)
        elif isinstance(const, tuple):
            for item in const:
                if _is_code_like(item):
                    yield from _walk_code_objects(item)


def detect_marshal_version(data: bytes) -> Optional[Tuple[int, int]]:
    """Detect 3.13/3.14 bare-marshal bytecode by structural validation.

    A payload is accepted for a version only if it parses as a code
    object and every nested code object decodes under that version's
    opcode/cache layout with in-range args.  Returns None when neither
    version validates (caller falls back to host handling).
    """
    for version in ((3, 14), (3, 13)):
        try:
            code = parse_marshal_code(data)
            for child in _walk_code_objects(code):
                decode_instructions(child, version)
        except Exception:
            continue
        return version
    return None


# Instruction lists are requested repeatedly for the same code object
# (CFG build, structure pass, body emit, child scan): measured on
# stdlib 3.14 modules, re-running dis each time was the single largest
# cost and made large onefile payloads look hung on slow devices.
# Cache per code object (weak keys: no leak, no id-reuse hazard) and
# hand out shallow copies so callers cannot mutate the cached list.
_INSTRUCTION_CACHE: Any = weakref.WeakKeyDictionary()


def get_instructions_for(
    code: Any, version: Optional[Tuple[int, int]] = None
) -> List[Any]:
    """Instructions for ``code``: native dis on a matching host, the
    embedded decoder for 3.13/3.14 bytecode on a mismatched host."""
    cache_key = version
    try:
        per_code = _INSTRUCTION_CACHE.get(code)
    except TypeError:
        per_code = None
    if per_code is not None and cache_key in per_code:
        return list(per_code[cache_key])
    host = sys.version_info[:2]
    if version is not None and version != host \
            and version in CROSS_VERSION_DECODABLE:
        result = decode_instructions(code, version)
    elif _is_code_like(code) and not isinstance(code, CodeType) \
            and version in CROSS_VERSION_DECODABLE:
        # A CodeLike read from a .pyc has no co_lines/co_positions, so
        # the host dis cannot decode it even when the versions match.
        result = decode_instructions(code, version)
        # Other versions: best effort through host dis (marshal may
        # still load); failures surface as named errors upstream.
    else:
        try:
            result = list(dis.get_instructions(code, **get_dis_kwargs()))
        except TypeError:
            result = list(dis.get_instructions(code))
    try:
        if per_code is None:
            per_code = {}
            _INSTRUCTION_CACHE[code] = per_code
        per_code[cache_key] = result
    except TypeError:
        pass
    return list(result)


def _is_jump_instruction(instr: Any) -> bool:
    return instr.opname.startswith(JUMP_PREFIXES)


def _literal_bytes(node: ast.AST) -> Optional[bytes]:
    try:
        value = ast.literal_eval(node)
    except Exception:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return None


def _safe_unparse(node: ast.AST) -> str:
    try:
        if hasattr(ast, "unparse"):
            return ast.unparse(node)
    except Exception:
        pass
    try:
        return ast.dump(node)
    except Exception:
        return "<?>"


def _split_top_level(expr: str) -> List[str]:
    expr = expr.strip()
    if not expr:
        return []
    if expr[0] in "([{" and expr[-1] in ")]}":
        expr = expr[1:-1].strip()
    if not expr:
        return []
    parts: List[str] = []
    depth = 0
    start = 0
    quote: Optional[str] = None
    esc = False
    for i, ch in enumerate(expr):
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(expr[start:i].strip())
            start = i + 1
    tail = expr[start:].strip()
    if tail:
        parts.append(tail)
    return parts


# ---------------------------------------------------------------------------
# .pyc / marshal loading
# ---------------------------------------------------------------------------


def detect_version_from_magic(raw: bytes) -> Optional[Tuple[int, int]]:
    for magic, version in MAGIC_TO_VERSION.items():
        if raw.startswith(magic):
            return version
    return None


def read_pyc_file(path: Path) -> Tuple[PycHeader, Any]:
    try:
        raw = path.read_bytes()
    except Exception as exc:
        raise RuntimeError(f"Cannot read file {path}: {format_exception(exc)}") from exc

    if len(raw) < 12:
        raise RuntimeError(f"File too small: {len(raw)} bytes")

    version = detect_version_from_magic(raw)
    candidate_sizes = HEADER_SIZE_CANDIDATES.get(version, DEFAULT_HEADER_SIZES)
    last_error: Optional[BaseException] = None
    host = sys.version_info[:2]

    for size in candidate_sizes:
        if size > len(raw):
            continue
        try:
            if version in CROSS_VERSION_DECODABLE and version != host:
                # Host marshal.loads garbles foreign code objects;
                # parse the marshal stream directly so the original
                # 3.13/3.14 bytecode survives for decode_instructions.
                obj = parse_marshal_code(raw[size:], version)
            else:
                obj = marshal.loads(raw[size:])
        except Exception as exc:
            if last_error is None:
                last_error = exc
            continue
        if _is_code_like(obj):
            if isinstance(obj, CodeLike):
                obj.marshal_version = version
            bitfield = int.from_bytes(raw[4:8], "little") if len(raw) >= 8 else None
            return PycHeader(version=version, header_size=size, raw_magic=raw[:4], bitfield=bitfield), obj

    if last_error is not None:
        raise RuntimeError(f"Could not decode {path}: {format_exception(last_error)}")
    raise RuntimeError(f"Could not decode {path}")


def _is_marshal_import_call(node: ast.AST, importlib_aliases: Set[str]) -> bool:
    if not isinstance(node, ast.Call) or not node.args:
        return False
    first = node.args[0]
    try:
        mod_name = ast.literal_eval(first)
    except Exception:
        return False
    if mod_name != "marshal":
        return False
    func = node.func
    if isinstance(func, ast.Name) and func.id == "__import__":
        return True
    if isinstance(func, ast.Attribute) and func.attr == "import_module":
        if isinstance(func.value, ast.Name) and func.value.id in importlib_aliases:
            return True
    return False


def _compile_variants(text: str) -> List[str]:
    variants = [text]
    lines = text.splitlines()
    for i in range(len(lines)):
        candidate = "\n".join(lines[i:]).strip()
        if candidate:
            variants.append(candidate)
    return variants


def extract_marshaled_code_object(source: str) -> Optional[Any]:
    try:
        tree = ast.parse(source)
    except Exception:
        try:
            return compile(source, "<string>", "exec")
        except Exception:
            return None

    marshal_aliases: Set[str] = {"marshal"}
    importlib_aliases: Set[str] = {"importlib"}
    loads_aliases: Set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "marshal":
                    marshal_aliases.add(alias.asname or alias.name)
                elif alias.name == "importlib":
                    importlib_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module == "marshal":
                for alias in node.names:
                    if alias.name == "loads":
                        loads_aliases.add(alias.asname or alias.name)
            elif node.module == "importlib":
                for alias in node.names:
                    if alias.name == "import_module":
                        importlib_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.Assign):
            value = node.value
            if _is_marshal_import_call(value, importlib_aliases):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        marshal_aliases.add(target.id)
            if isinstance(value, ast.Attribute) and value.attr == "loads":
                base = value.value
                if isinstance(base, ast.Name) and base.id in marshal_aliases:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            loads_aliases.add(target.id)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        is_candidate = False
        if isinstance(func, ast.Name) and func.id in loads_aliases:
            is_candidate = True
        elif isinstance(func, ast.Attribute) and func.attr == "loads":
            base = func.value
            if isinstance(base, ast.Name) and base.id in marshal_aliases:
                is_candidate = True
            elif _is_marshal_import_call(base, importlib_aliases):
                is_candidate = True
        if not is_candidate:
            continue

        data = _literal_bytes(node.args[0])
        if data is None:
            continue

        detected = detect_marshal_version(data)
        if detected is not None and detected != sys.version_info[:2]:
            try:
                obj = parse_marshal_code(data)
                obj.marshal_version = detected
                return obj
            except Exception:
                pass
        try:
            obj = marshal.loads(data)
            if isinstance(obj, CodeType):
                return obj
        except Exception:
            pass

        try:
            text_content = data.decode("utf-8", errors="ignore")
        except Exception:
            continue

        for candidate in _compile_variants(text_content):
            try:
                return compile(candidate, "<string>", "exec")
            except Exception:
                continue

    try:
        return compile(source, "<string>", "exec")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Expression builder
# ---------------------------------------------------------------------------


# --------------------------------------------------------------------------
# Structured control flow
#
# The linear emitter below walks bytecode in address order, so a
# conditional jump used to leave its guarded statements flat: every
# branch of an if/elif ran one after another and a loop body ran once.
# Jumps and their conditions are now carried as markers in the
# statement stream, and a second pass rebuilds if/elif/else, while and
# for blocks (with break/continue) from the jump targets.  Anything the
# pass cannot place with confidence is left flat, exactly as before, so
# recovery never gets worse than the linear output.
# --------------------------------------------------------------------------

_MARKER_PREFIX = "\x00M\x00"
_MARKER_UNSAFE = re.compile(r"<\?>")
_FOR_ITEM_RE = re.compile(
    r"([A-Za-z_]\w*) = next\(iter\((.+)\), None\)")
# Synthetic exception residue: a loop rebuilt around it would be
# nonsense, so those guards stay flat.
_SYNTHETIC_EXC = re.compile(r"_exc_info|_exc\b")
_CONTROL_PREFIXES = ("JUMP", "POP_JUMP", "RAISE", "RETURN", "FOR_ITER",
                     "SEND", "YIELD", "END_FOR")


def _marker(kind: str, offset: int, a: str, b, c: str) -> str:
    return "\x00M\x00%s\x00%s\x00%s\x00%s\x00%s" % (
        kind, offset, a, "" if b is None else b, c)


def _parse_marker(text: str):
    if not isinstance(text, str) or not text.startswith(_MARKER_PREFIX):
        return None
    parts = text.split("\x00")
    if len(parts) != 7:
        return None
    try:
        offset = int(parts[3])
    except Exception:
        return None
    return (parts[2], offset, parts[4], parts[5], parts[6])


def _jump_target(instr: Any) -> Optional[int]:
    value = getattr(instr, "argval", None)
    if isinstance(value, int):
        return value
    return None


def _target_value(text) -> Optional[int]:
    try:
        return int(text)
    except Exception:
        return None


def _indent_lines(lines: List[str]) -> List[str]:
    return ["    " + line if line else line for line in lines]


def _condition_text(cond: str, sense: str) -> str:
    cond = cond.strip()
    if sense == "true":
        return "not (%s)" % cond
    if sense == "none":
        return "(%s) is None" % cond
    if sense == "not_none":
        return "(%s) is not None" % cond
    return cond


_ASSIGN_RE = re.compile(
    r"([A-Za-z_]\w*)\s*(?:[-+*/%&|^@]|//|\*\*|<<|>>)?=(?!=)")
_NAME_RE = re.compile(r"[A-Za-z_]\w*")


def _loop_terminates(body: List[str], guard: str) -> bool:
    """True when a rebuilt while loop can change its own guard."""
    assigned = set()
    for line in body:
        match = _ASSIGN_RE.match(line.strip())
        if match:
            assigned.add(match.group(1))
        if line.strip() == "break":
            return True
    return bool(assigned & set(_NAME_RE.findall(guard)))


def _first_item_at_or_after(items, offset, start, end) -> int:
    """Index of the first stream item that begins at ``offset`` or later.

    Markers count: an elif/else branch starts with a jump marker whose
    condition produced no statement, and it must begin the block rather
    than be swallowed by the branch before it.
    """
    for index in range(start, end):
        if items[index][1] >= offset:
            return index
    return end


# Conditional jumps that select between two *values* (ternary, and/or)
# instead of guarding statements.  They are folded back into one
# expression before the statement stream is built.
_EXPR_JUMP_SENSE = {
    "POP_JUMP_IF_FALSE": "false",
    "POP_JUMP_IF_TRUE": "true",
    "POP_JUMP_FORWARD_IF_FALSE": "false",
    "POP_JUMP_FORWARD_IF_TRUE": "true",
}


# Instructions that neither touch the value stack nor produce source:
# they may sit between the operands of a folded expression.
_STACK_NEUTRAL = frozenset({
    "TO_BOOL", "NOT_TAKEN", "NOP", "CACHE", "EXTENDED_ARG", "RESUME",
    "COPY_FREE_VARS", "MAKE_CELL", "PUSH_NULL", "PRECALL",
})


def _scan_back_over_skips(instrs, index):
    while index >= 0 and instrs[index].opname in _STACK_NEUTRAL:
        index -= 1
    return index


def _scan_forward_over_skips(instrs, index):
    while index < len(instrs) and instrs[index].opname in _STACK_NEUTRAL:
        index += 1
    return index


def _index_at_or_after(instrs, offset, start):
    # Instruction offsets ascend by construction (both decoders emit
    # them in stream order), so this is a binary search, not a scan:
    # folding asks it once per conditional jump and a linear scan made
    # large functions quadratic before any expression was built.
    lo, hi = start, len(instrs)
    while lo < hi:
        mid = (lo + hi) // 2
        if instrs[mid].offset >= offset:
            hi = mid
        else:
            lo = mid + 1
    return lo


# Memo for _sub_expressions.  Building a slice is a pure function of
# (code, version, code_names, instruction list, start, end, count,
# initial): it runs on a fresh sub-builder seeded only with
# ``initial`` and never reads or mutates the caller's stack.  Folding
# nevertheless re-asks for the same slices combinatorially -- the
# duplicated-continuation ternary search tries every split of a
# branch, each split re-folds every nested conditional, and each of
# those re-tries its own splits -- which made large stdlib modules
# (ast, inspect, getopt) take minutes or hit the per-file timeout
# with no output at all.  Caching the (identical) result per slice
# turns that exponential re-derivation into one build per distinct
# slice.  Entries keep references to the instruction list / code /
# code_names so their ids cannot be recycled while cached; the cache
# is dropped wholesale past a bound so a long batch cannot grow it
# without limit (dropping only costs recomputation, never a
# different result).
_SUB_EXPRESSIONS_CACHE = {}
_SUB_EXPRESSIONS_CACHE_LIMIT = 65536
_CACHE_MISS = object()


def _sub_expressions(builder, instrs, start, end, count, initial=()):
    """``count`` expressions from an instruction slice, or None."""
    if start >= end:
        return None
    cache_key = (id(instrs), id(builder.code), builder.version,
                 id(builder.code_names), start, end, count,
                 tuple(initial))
    cached = _SUB_EXPRESSIONS_CACHE.get(cache_key, _CACHE_MISS)
    if cached is not _CACHE_MISS:
        result = cached[3]
        return list(result) if result is not None else None
    result = _sub_expressions_uncached(
        builder, instrs, start, end, count, initial)
    if len(_SUB_EXPRESSIONS_CACHE) >= _SUB_EXPRESSIONS_CACHE_LIMIT:
        _SUB_EXPRESSIONS_CACHE.clear()
    _SUB_EXPRESSIONS_CACHE[cache_key] = (
        instrs, builder.code, builder.code_names,
        list(result) if result is not None else None)
    return result


def _sub_expressions_uncached(builder, instrs, start, end, count,
                              initial=()):
    sub = ExpressionBuilder(
        builder.code, version=builder.version,
        code_names=builder.code_names,
    )
    sub.reset()
    for expr in initial:
        sub.stack.push(expr, origin="SEED", is_temp=False)
    index = start
    while index < end:
        instr = instrs[index]
        if instr.opname == "COPY":
            next_index, folded = _named_expression(sub, instrs, index)
            if folded:
                index = next_index
                continue
        if instr.opname in _EXPR_JUMP_SENSE or instr.opname in (
                "JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"):
            # A chain like ``a and b and c`` nests one fold inside the
            # other's slice, so the sub-builder folds as well.
            folded = _fold_conditional(sub, instrs, index)
            if folded is not None:
                index, expression = folded
                sub.stack.push(expression, origin="FOLD", is_temp=True)
                continue
        if sub.process_instruction(instr):
            return None
        index += 1
    if len(sub.stack) != count:
        return None
    return [sub.stack.pop().expr for _ in range(count)][::-1]


def _sub_any(builder, instrs, start, end, count, seed=()):
    """Build ``count`` values, with the loop-item seed or without it.

    3.13+ reload the loop item with a fused pair load, so a slice may
    or may not expect that value to be already on the stack; both
    readings are tried and the one that balances wins.
    """
    for initial in ((seed, ()) if seed else ((),)):
        built = _sub_expressions(builder, instrs, start, end, count,
                                 initial)
        if built is not None:
            return built
    return None


def _sub_expression(builder, instrs, start, end):
    """One expression built from an instruction slice, or None.

    Returns None unless the slice yields exactly one stack value and no
    statements, which is what makes folding safe: a branch with a side
    effect or a nested jump is left to the statement pass.
    """
    if start >= end:
        return None
    # Delegate to the folding slice builder so a nested ternary,
    # and/or chain, chained comparison or walrus inside the slice is
    # folded too instead of flattening the whole expression.  The
    # slice strictly shrinks on every nested fold, so this terminates.
    built = _sub_expressions(builder, instrs, start, end, 1)
    if built is None or "<?" in built[0]:
        return None
    return built[0]


_SIMPLE_OPERAND = re.compile(
    r"^([A-Za-z_]\w*(\.[A-Za-z_]\w*)*|-?\d[\w.]*|'(?:[^'\\]|\\.)*'"
    r'|"(?:[^"\\]|\\.)*"|True|False|None)$')


def _named_expression(builder, instrs, index):
    """Fold ``COPY 1; STORE_*`` into ``(name := value)``.

    The value stays on the stack in a named expression, so emitting a
    plain assignment instead would evaluate the right-hand side twice
    and could change behaviour when it has side effects.  Returns
    ``(next_index, True)`` when folded.
    """
    if instrs[index].opname != "COPY" or int(instrs[index].arg or 0) != 1:
        return index, False
    if index + 1 >= len(instrs):
        return index, False
    store = instrs[index + 1]
    if not store.opname.startswith("STORE_") or not isinstance(
            store.argval, str):
        return index, False
    if len(builder.stack) < 1:
        return index, False
    value = builder.stack.pop().expr
    if not value or "<?" in value:
        return index, False
    builder.stack.push("(%s := %s)" % (store.argval, value),
                       origin="NAMED", is_temp=False)
    return index + 2, True


def _fold_conditional(builder, instrs, index):
    """Fold a value-selecting conditional jump at ``index``.

    Returns ``(next_index, expression)`` or None when the pattern is
    not a pure expression, so nothing is lost by not folding it.
    """
    jump = instrs[index]
    target = _jump_target(jump)
    if target is None:
        return None
    target_index = _index_at_or_after(instrs, target, index + 1)
    sense = _EXPR_JUMP_SENSE.get(jump.opname)
    if sense is None and jump.opname not in ("JUMP_IF_FALSE_OR_POP",
                                             "JUMP_IF_TRUE_OR_POP"):
        return None
    # ``A and B`` / ``A or B``: COPY 1; [TO_BOOL/NOT_TAKEN/NOP]*;
    # <jump>; POP_TOP; B.  The COPY is not always adjacent: 3.13/3.14
    # insert TO_BOOL before the jump and NOT_TAKEN after it, so the
    # scan skips instructions with no stack effect instead of requiring
    # an exact layout.
    copy_index = _scan_back_over_skips(instrs, index - 1)
    after_jump = _scan_forward_over_skips(instrs, index + 1)
    # Chained comparison ``a < b < c`` must be tried before and/or:
    # both shapes are COPY 1; POP_JUMP_IF_FALSE; POP_TOP, but the chain
    # keeps the middle operand under the first comparison and unwinds
    # it on the failure path with SWAP 2; POP_TOP.  3.13/3.14 also
    # duplicate the continuation (the CALL that consumes the result)
    # on both paths instead of jumping to a merge, so the right-hand
    # comparison is located inside the slice and the duplicated tail
    # is verified instruction by instruction before it is skipped.
    # Only a simple middle operand (a name or attribute chain) is
    # folded, since repeating a call would evaluate it twice; a call
    # middle stays flat and is reported as a named gap.
    if (sense == "false" and target_index + 1 < len(instrs)
            and instrs[target_index].opname == "SWAP"
            and int(instrs[target_index].arg or 0) == 2
            and instrs[target_index + 1].opname == "POP_TOP"):
        has_copy = (copy_index >= 0
                    and instrs[copy_index].opname == "COPY"
                    and int(instrs[copy_index].arg or 0) == 1)
        depth = 3 if has_copy else 2
        middle = builder.stack.peek_at(depth)
        compare = builder.stack.peek_at(depth - 1)
        if (middle is not None and compare is not None
                and str(compare.expr).startswith("(")):
            # A middle operand with side effects is bound once with a
            # walrus instead of being repeated (which would evaluate
            # it twice) or left flat.
            middle_expr = str(middle.expr)
            left_expr = str(compare.expr)
            if not _SIMPLE_OPERAND.match(middle_expr):
                at = left_expr.rfind(middle_expr)
                if at < 0 or "<?" in middle_expr:
                    middle_expr = None
                else:
                    taken = set(getattr(builder.code, "co_varnames", ()))
                    taken |= set(getattr(builder.code, "co_names", ()))
                    temp = "_chain_value"
                    suffix = 1
                    while temp in taken:
                        suffix += 1
                        temp = "_chain_value_%d" % suffix
                    left_expr = (left_expr[:at]
                                 + "(%s := %s)" % (temp, middle_expr)
                                 + left_expr[at + len(middle_expr):])
                    middle_expr = temp
            start = after_jump
            if start < len(instrs) and instrs[start].opname == "POP_TOP":
                start += 1
            for pos in range(start, target_index):
                if middle_expr is None:
                    break
                if instrs[pos].opname not in (
                        "COMPARE_OP", "IS_OP", "CONTAINS_OP"):
                    continue
                right = _sub_expressions(
                    builder, instrs, start, pos + 1, 1, (middle_expr,))
                if right is None or "<?" in right[0]:
                    continue
                tail = instrs[pos + 1:target_index]
                if tail and tail[-1].opname in (
                        "JUMP_FORWARD", "JUMP", "JUMP_ABSOLUTE"):
                    tail = tail[:-1]
                duplicated = instrs[target_index + 2:
                                    target_index + 2 + len(tail)]
                if len(duplicated) != len(tail) or any(
                        a.opname != b.opname or (a.arg or 0) != (b.arg or 0)
                        or str(a.argval) != str(b.argval)
                        for a, b in zip(tail, duplicated)):
                    continue
                if has_copy:
                    builder.stack.pop()
                builder.stack.pop()  # the first comparison
                builder.stack.pop()  # the kept middle operand
                return (target_index + 2,
                        "(%s and %s)" % (left_expr, right[0]))
    if (copy_index >= 0 and instrs[copy_index].opname == "COPY"
            and int(instrs[copy_index].arg or 0) == 1
            and after_jump < len(instrs)
            and instrs[after_jump].opname == "POP_TOP"
            and len(builder.stack) >= 2):
        right = _sub_expression(builder, instrs, after_jump + 1,
                                target_index)
        if right is None:
            return None
        builder.stack.pop()
        left = builder.stack.pop().expr
        operator = "and" if sense == "false" else "or"
        return target_index, "(%s %s %s)" % (left, operator, right)
    # ``A and B`` / ``A or B`` before 3.12: the value stays on the
    # stack in the taken branch and is popped in the other one.
    if jump.opname in ("JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"):
        right = _sub_expression(builder, instrs, index + 1, target_index)
        if right is None or not builder.stack:
            return None
        left = builder.stack.pop().expr
        operator = ("and" if jump.opname == "JUMP_IF_FALSE_OR_POP"
                    else "or")
        return target_index, "(%s %s %s)" % (left, operator, right)
    # ``A if cond else B``: <jump>; A; JUMP_FORWARD; B
    if (sense == "false" and target_index - 1 > index
            and instrs[target_index - 1].opname in ("JUMP_FORWARD", "JUMP")):
        merge = _jump_target(instrs[target_index - 1])
        if merge is None:
            return None
        merge_index = _index_at_or_after(instrs, merge, target_index)
        then_expr = _sub_expression(builder, instrs, index + 1,
                                    target_index - 1)
        else_expr = _sub_expression(builder, instrs, target_index,
                                    merge_index)
        if then_expr is None or else_expr is None or not builder.stack:
            return None
        condition = builder.stack.pop().expr
        return merge_index, "(%s if %s else %s)" % (
            then_expr, condition, else_expr)
    # ``A if cond else B`` with a duplicated continuation: the
    # compiler copies the consuming tail (CALL/POP_TOP/RETURN, a
    # store, ...) into both branches instead of jumping to a merge.
    # The then-branch is ``A; <tail>`` and the else-branch is
    # ``B; <tail>`` with the tail verified identical; folding keeps
    # the else copy of the tail as the continuation.
    if sense == "false" and builder.stack:
        for split in range(index + 2, target_index):
            # Cheap necessary condition first: the duplicated tail
            # must start with a consuming instruction.  Building the
            # then-expression for splits that cannot be a tail was
            # the hot path on ordinary statement ``if`` blocks, whose
            # branch is not a ternary at all.
            tail = instrs[split:target_index]
            if not tail or (tail[0].opname not in (
                    "CALL", "CALL_FUNCTION", "POP_TOP", "RETURN_VALUE",
                    "RETURN_CONST") and not tail[0].opname.startswith(
                    "STORE_")):
                continue
            then_expr = _sub_expression(builder, instrs, index + 1, split)
            if then_expr is None:
                continue
            for end in range(target_index + 1,
                             min(len(instrs), target_index + 64)):
                duplicated = instrs[end:end + len(tail)]
                if len(duplicated) != len(tail) or any(
                        a.opname != b.opname or (a.arg or 0) != (b.arg or 0)
                        or str(a.argval) != str(b.argval)
                        for a, b in zip(tail, duplicated)):
                    continue
                else_expr = _sub_expression(
                    builder, instrs, target_index, end)
                if else_expr is None:
                    continue
                condition = builder.stack.pop().expr
                return end, "(%s if %s else %s)" % (
                    then_expr, condition, else_expr)
    return None


_COMP_BUILDERS = {"BUILD_LIST": ("[", "]", "LIST_APPEND"),
                  "BUILD_SET": ("{", "}", "SET_ADD"),
                  "BUILD_MAP": ("{", "}", "MAP_ADD")}


def _fold_comprehension(builder, instrs, index):
    """Fold an inlined comprehension (PEP 709, 3.12+) into one value.

    The compiler emits the loop inline, so the container is a stack
    slot: ``GET_ITER; LOAD_FAST_AND_CLEAR v; SWAP 2; BUILD_LIST 0;
    SWAP 2; FOR_ITER ...; STORE_FAST v; <filter>; <element>;
    LIST_APPEND``.  Returns ``(next_index, expression)`` or None.
    """
    if instrs[index].opname != "GET_ITER":
        return None
    # Sequential scan of the comprehension prologue instead of fixed
    # offsets: the compiler orders GET_ITER / LOAD_FAST_AND_CLEAR /
    # SWAP / BUILD_* slightly differently across 3.12-3.14, and a
    # nested iterable adds a second GET_ITER.  Every loop variable
    # (and every walrus target assigned inside) is cleared up front
    # and restored in the tail, so all saved names are collected.
    saved_names = []
    build = None
    for_iter = None
    scan = index + 1
    while scan < len(instrs):
        opname = instrs[scan].opname
        if opname == "FOR_ITER":
            for_iter = instrs[scan]
            break
        if opname == "LOAD_FAST_AND_CLEAR":
            if isinstance(instrs[scan].argval, str):
                saved_names.append(instrs[scan].argval)
        elif opname == "GET_ITER":
            pass  # nested iterable
        elif opname == "SWAP":
            pass
        elif opname in _COMP_BUILDERS:
            if int(instrs[scan].arg or 0) != 0:
                return None
            build = instrs[scan]
        elif opname in _STACK_NEUTRAL:
            pass
        else:
            return None
        scan += 1
    if for_iter is None or build is None or not saved_names:
        return None
    store_index = scan + 1
    if store_index >= len(instrs):
        return None
    store = instrs[store_index]
    if not store.opname.startswith("STORE_FAST"):
        return None
    loop_var = store.argval
    seed = []
    if isinstance(loop_var, tuple):
        # 3.13+: STORE_FAST_LOAD_FAST stores the item and immediately
        # reloads it for the element expression.
        loop_var = loop_var[0]
        seed = [str(loop_var)]
    if not isinstance(loop_var, str):
        return None
    loop_end = _jump_target(for_iter)
    if loop_end is None:
        return None
    body_scan_start = store_index + 1
    end_index = _index_at_or_after(instrs, loop_end, body_scan_start)
    opener, closer, append_op = _COMP_BUILDERS[build.opname]
    append_index = None
    for scan in range(body_scan_start, end_index):
        if instrs[scan].opname == append_op:
            append_index = scan
            break
    if append_index is None:
        return None
    # Clause sequence between the first store and the append: any mix
    # of filters (``<cond>; POP_JUMP_IF_TRUE keep; JUMP_BACKWARD``)
    # and inner loops (``<iterable>; GET_ITER; FOR_ITER; STORE v``),
    # in source order, then the element expression.  Anything that
    # does not parse as a clause is the element; if the element slice
    # does not balance, the whole comprehension stays flat.
    extra_clauses = []
    pointer = body_scan_start
    cur_seed = seed
    while pointer < append_index:
        filter_at = None
        for scan in range(pointer, append_index):
            if instrs[scan].opname in (
                    "POP_JUMP_IF_TRUE", "POP_JUMP_FORWARD_IF_TRUE",
                    "POP_JUMP_IF_FALSE", "POP_JUMP_FORWARD_IF_FALSE"):
                after = _scan_forward_over_skips(instrs, scan + 1)
                if after < len(instrs) and instrs[after].opname.startswith(
                        "JUMP_BACKWARD"):
                    filter_at = (scan, after)
                    break
        inner_at = None
        for scan in range(pointer, append_index):
            if instrs[scan].opname == "FOR_ITER":
                get_iter = scan - 1
                while get_iter >= pointer and instrs[get_iter].opname in (
                        "SWAP", "NOP", "NOT_TAKEN"):
                    get_iter -= 1
                if get_iter >= pointer and instrs[get_iter].opname == \
                        "GET_ITER":
                    inner_at = (get_iter, scan)
                break
        if inner_at is not None and (filter_at is None
                                     or inner_at[1] < filter_at[0]):
            get_iter, inner_for = inner_at
            if pointer == get_iter and cur_seed:
                # STORE_FAST_LOAD_FAST already loaded the iterable.
                built = [cur_seed[0]]
            else:
                built = _sub_any(builder, instrs, pointer, get_iter, 1,
                                 cur_seed)
            store_at = inner_for + 1
            if built is None or store_at >= append_index or not \
                    instrs[store_at].opname.startswith("STORE_FAST"):
                return None
            inner_var = instrs[store_at].argval
            cur_seed = []
            if isinstance(inner_var, tuple):
                inner_var = inner_var[0]
                cur_seed = [str(inner_var)]
            if not isinstance(inner_var, str):
                return None
            extra_clauses.append(
                "for %s in %s" % (inner_var, built[0]))
            pointer = store_at + 1
            continue
        if filter_at is not None:
            scan, after = filter_at
            built = _sub_any(builder, instrs, pointer, scan, 1, cur_seed)
            if built is None:
                return None
            condition = built[0]
            if instrs[scan].opname.endswith("IF_FALSE"):
                condition = "not (%s)" % condition
            extra_clauses.append("if %s" % condition)
            pointer = after + 1
            cur_seed = []
            continue
        break
    wanted = 2 if build.opname == "BUILD_MAP" else 1
    if pointer == append_index and len(cur_seed) == wanted:
        # The element is exactly the reloaded loop variable.
        built = list(cur_seed)
    else:
        built = _sub_any(builder, instrs, pointer, append_index, wanted,
                         cur_seed)
    if built is None or not builder.stack:
        return None
    if wanted == 2:
        body = "%s: %s" % (built[0], built[1])
    else:
        body = built[0]
    if "<?" in body:
        return None
    # Skip the loop tail: END_FOR, POP_ITER/POP_TOP, SWAP, then one
    # STORE_FAST restore per saved name.
    next_index = end_index
    restored = set()
    while next_index < len(instrs):
        opname = instrs[next_index].opname
        if opname in ("END_FOR", "POP_ITER", "POP_TOP", "SWAP", "NOP",
                      "NOT_TAKEN"):
            next_index += 1
            continue
        if opname == "STORE_FAST" and instrs[next_index].argval in \
                saved_names:
            # LOAD_FAST_AND_CLEAR cleared the name; this store puts it
            # back, so it belongs to the comprehension, not to the
            # surrounding code.
            restored.add(instrs[next_index].argval)
            next_index += 1
            continue
        break
    if restored != set(saved_names):
        # Without every restore the tail shape is not a comprehension
        # we understand; leave the instructions to the statement pass.
        # (The iterable is only popped after this check, so falling
        # back cannot corrupt the surrounding stack.)
        return None
    iterable = builder.stack.pop().expr
    clause = "for %s in %s" % (loop_var, iterable)
    if extra_clauses:
        clause += " " + " ".join(extra_clauses)
    return next_index, "%s%s %s%s" % (opener, body, clause, closer)

_COMP_PLACEHOLDER = "\x00ITERABLE\x00"


def _comp_loop_var(instrs, index):
    """Loop target after FOR_ITER; (text, next_index) or None."""
    if index >= len(instrs):
        return None
    if instrs[index].opname in ("UNPACK_SEQUENCE", "UNPACK_EX"):
        unpack = instrs[index]
        if unpack.opname == "UNPACK_SEQUENCE":
            count, star_at = int(unpack.arg or 0), None
        else:
            before, after = int(unpack.arg or 0) & 0xFF, \
                int(unpack.arg or 0) >> 8
            count, star_at = before + after + 1, before
        names = []
        probe = index + 1
        while len(names) < count:
            if probe >= len(instrs) or not instrs[probe].opname.startswith(
                    "STORE_"):
                return None
            if isinstance(instrs[probe].argval, tuple):
                names.extend(instrs[probe].argval)
            else:
                names.append(instrs[probe].argval)
            probe += 1
        parts = ["*" + name if pos == star_at else name
                 for pos, name in enumerate(names)]
        return ", ".join(parts), probe
    if instrs[index].opname.startswith("STORE_") and isinstance(
            instrs[index].argval, str):
        return instrs[index].argval, index + 1
    return None


def _comp_code_expression(code, version, code_names):
    """Comprehension expression template for a pre-3.12 comp code object.

    Before PEP 709 a comprehension is its own code object
    (``<listcomp>`` and friends) called with ``iter(iterable)``.
    Returns a template containing ``_COMP_PLACEHOLDER`` where the
    iterable goes, or None when the shape is not recognised.
    """
    if code.co_name not in ("<listcomp>", "<setcomp>", "<dictcomp>",
                            "<genexpr>"):
        return None
    try:
        instrs = list(get_instructions_for(code, version))
    except Exception:
        return None
    builder = ExpressionBuilder(code, version=version,
                                code_names=code_names)
    builder.reset()
    index = 0
    while index < len(instrs) and instrs[index].opname in (
            "RESUME", "RESUME_QUICK", "NOP", "BUILD_LIST", "BUILD_SET",
            "BUILD_MAP", "LOAD_FAST", "LOAD_DEREF", "GEN_START",
            "RETURN_GENERATOR", "POP_TOP"):
        index += 1
    if index >= len(instrs) or instrs[index].opname != "FOR_ITER":
        return None
    parsed = _comp_loop_var(instrs, index + 1)
    if parsed is None:
        return None
    loop_var, pointer = parsed
    clauses = ["for %s in %s" % (loop_var, _COMP_PLACEHOLDER)]
    append_at = None
    append_op = None
    for scan in range(pointer, len(instrs)):
        if instrs[scan].opname in ("LIST_APPEND", "SET_ADD", "MAP_ADD",
                                   "YIELD_VALUE"):
            append_at, append_op = scan, instrs[scan].opname
            break
    if append_at is None:
        return None
    seed = []
    while pointer < append_at:
        filter_at = None
        for scan in range(pointer, append_at):
            if instrs[scan].opname in (
                    "POP_JUMP_IF_FALSE", "POP_JUMP_BACKWARD_IF_FALSE",
                    "POP_JUMP_FORWARD_IF_FALSE", "POP_JUMP_IF_TRUE",
                    "POP_JUMP_BACKWARD_IF_TRUE",
                    "POP_JUMP_FORWARD_IF_TRUE"):
                filter_at = scan
                break
        inner_at = None
        for scan in range(pointer, append_at):
            if instrs[scan].opname == "FOR_ITER":
                get_iter = scan - 1
                while get_iter >= pointer and instrs[get_iter].opname in (
                        "SWAP", "NOP", "NOT_TAKEN"):
                    get_iter -= 1
                if get_iter >= pointer and \
                        instrs[get_iter].opname == "GET_ITER":
                    inner_at = (get_iter, scan)
                break
        if inner_at is not None and (filter_at is None
                                     or inner_at[1] < filter_at):
            get_iter, inner_for = inner_at
            built = _sub_any(builder, instrs, pointer, get_iter, 1, seed)
            if built is None:
                return None
            parsed = _comp_loop_var(instrs, inner_for + 1)
            if parsed is None:
                return None
            inner_var, pointer = parsed
            clauses.append("for %s in %s" % (inner_var, built[0]))
            seed = []
            continue
        if filter_at is not None:
            built = _sub_any(builder, instrs, pointer, filter_at, 1, seed)
            if built is None:
                return None
            condition = built[0]
            if instrs[filter_at].opname.endswith("IF_TRUE"):
                condition = "not (%s)" % condition
            clauses.append("if %s" % condition)
            pointer = filter_at + 1
            while pointer < len(instrs) and instrs[pointer].opname in (
                    "NOT_TAKEN", "NOP"):
                pointer += 1
            seed = []
            continue
        break
    wanted = 2 if append_op == "MAP_ADD" else 1
    built = _sub_any(builder, instrs, pointer, append_at, wanted, seed)
    if built is None or any("<?" in part for part in built):
        return None
    body = "%s: %s" % (built[0], built[1]) if wanted == 2 else built[0]
    clause = " ".join(clauses)
    if append_op == "LIST_APPEND":
        return "[%s %s]" % (body, clause)
    if append_op == "SET_ADD":
        return "{%s %s}" % (body, clause)
    if append_op == "MAP_ADD":
        return "{%s %s}" % (body, clause)
    return "(%s %s)" % (body, clause)


def _replace_comp_call(line, name, template):
    """Replace ``name(iter(EXPR))`` in one line; (line, replaced)."""
    needle = name + "("
    at = line.find(needle)
    if at < 0:
        return line, False
    start = at + len(needle)
    depth = 1
    quote = None
    probe = start
    while probe < len(line) and depth:
        char = line[probe]
        if quote:
            if char == "\\":
                probe += 1
            elif char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        probe += 1
    if depth:
        return line, False
    argument = line[start:probe - 1].strip()
    if argument.startswith("iter(") and argument.endswith(")"):
        argument = argument[5:-1]
    replaced = template.replace(_COMP_PLACEHOLDER, argument)
    return line[:at] + replaced + line[probe:], True


def _structure_items(items, kind: str, ctx=None) -> List[str]:
    """Rebuild blocks from markers, or fall back to the flat stream.

    With a CFG context, try/except/finally, except* and with are
    rebuilt by ``structure.render_block`` first; anything it cannot
    place with confidence stays in the if/for block pass, and any
    failure there falls back to the flat stream.
    """
    flat = [item[2] for item in items if item[0] == "stmt"]
    if ctx is None and not any(item[0] != "stmt" for item in items):
        return flat
    try:
        return _build_block(items, 0, len(items), None, ctx=ctx)
    except Exception:
        return flat


def _build_block(items, start: int, end: int, loop, ctx=None,
                 hook: bool = True) -> List[str]:
    if hook and ctx is not None:
        try:
            from .structure import render_block
            structured = render_block(ctx, items, start, end, loop)
            if structured is not None:
                return structured
        except Exception:
            pass
    lines: List[str] = []
    index = start
    while index < end:
        item = items[index]
        kind = item[0]
        if kind == "stmt":
            lines.append(item[2])
            index += 1
            continue
        if kind == "jump":
            target = _target_value(item[3])
            if loop is not None and target is not None:
                if item[4] == "fwd" and target >= loop["end"]:
                    lines.append("break")
                elif item[4] == "back" and target <= loop["head"]:
                    lines.append("continue")
            index += 1
            continue
        if kind == "for":
            loop_end = _target_value(item[3])
            if loop_end is None:
                index += 1
                continue
            if item[2] and "<?" in str(item[2]):
                # Unresolved operand: a header built from it would be
                # invalid source, so the loop stays flat.
                index += 1
                continue
            body_start = index + 1
            var = "_item"
            iterable = item[2] or "_iterable"
            if body_start < end and items[body_start][0] == "stmt":
                match = _FOR_ITEM_RE.fullmatch(items[body_start][2])
                if match:
                    var = match.group(1)
                    iterable = match.group(2) or iterable
                    body_start += 1
            stop = _first_item_at_or_after(items, loop_end, body_start, end)
            tail = stop
            if tail - 1 >= body_start and items[tail - 1][0] == "jump":
                tail -= 1
            body = _build_block(items, body_start, tail, {
                "head": item[1], "end": loop_end}, ctx=ctx)
            lines.append("for %s in %s:" % (var, iterable))
            lines.extend(_indent_lines(body or ["pass"]))
            index = stop
            continue
        if kind == "if":
            guard = _condition_text(item[2], item[4])
            target = _target_value(item[3])
            if target is None or "<?" in guard or _SYNTHETIC_EXC.search(guard):
                # Exception-handler residue: no block to rebuild, and
                # wrapping it would invent a guard that never existed.
                index += 1
                continue
            stop = _first_item_at_or_after(items, target, index + 1, end)
            closing = items[stop - 1] if stop - 1 > index else None
            if closing is not None and closing[0] == "jump":
                closing_target = _target_value(closing[3])
                # while: the body is closed by a jump back to the test.
                # 3.12+ repeats the test at the bottom; that duplicate
                # is the loop's own exit test, not a nested if.
                body_first = (items[index + 1][1]
                              if index + 1 < stop - 1 else item[1])
                if (loop is None and closing[4] == "back"
                        and closing_target is not None
                        and closing_target < target
                        and closing_target <= body_first
                        and not _SYNTHETIC_EXC.search(guard)):
                    body_end = stop - 1
                    if (body_end - 1 > index
                            and items[body_end - 1][0] == "if"
                            and _target_value(items[body_end - 1][3])
                            == target):
                        body_end -= 1
                    body = _build_block(items, index + 1, body_end, {
                        "head": closing_target, "end": target}, ctx=ctx)
                    # A recovered loop that cannot change its own guard
                    # would never terminate when the output is run, so
                    # it is only emitted when the body writes a name the
                    # guard reads (or breaks out).
                    if _loop_terminates(body, guard):
                        lines.append("while %s:" % guard)
                        lines.extend(_indent_lines(body or ["pass"]))
                        index = stop
                        continue
                    index += 1
                    continue
                # break: inside a loop, a forward jump past the loop
                # end leaves the loop.
                if (loop is not None and closing[4] == "fwd"
                        and closing_target is not None
                        and closing_target >= loop["end"]):
                    then_body = _build_block(
                        items, index + 1, stop - 1, loop, ctx=ctx)
                    lines.append("if %s:" % guard)
                    lines.extend(_indent_lines(then_body or ["break"]))
                    index = stop
                    continue
                # if/else: an unconditional forward jump ends the then
                # branch, and the else branch follows it.
                if (closing[4] == "fwd" and closing_target is not None
                        and closing_target > target):
                    else_end = _first_item_at_or_after(
                        items, closing_target, stop, end)
                    then_body = _build_block(items, index + 1, stop - 1, loop, ctx=ctx)
                    else_body = _build_block(items, stop, else_end, loop, ctx=ctx)
                    lines.append("if %s:" % guard)
                    lines.extend(_indent_lines(then_body or ["pass"]))
                    lines.append("else:")
                    lines.extend(_indent_lines(else_body or ["pass"]))
                    index = else_end
                    continue
            body = _build_block(items, index + 1, stop, loop, ctx=ctx)
            lines.append("if %s:" % guard)
            lines.extend(_indent_lines(body or ["pass"]))
            index = stop
            continue
        index += 1
    return lines


class ExpressionBuilder:
    """Opcode-to-expression reconstruction.

    The goal is to rebuild valid Python with sensible precedence and fewer
    artifacts than a literal opcode printer.
    """

    def __init__(
        self,
        code: Any,
        version: Optional[Tuple[int, int]] = None,
        code_names: Optional[Dict[int, str]] = None,
    ):
        self.code = code
        self.version = version or sys.version_info[:2]
        self.code_names = code_names or {}
        self.stack = SafeStack()
        self.pending_kw_names: Tuple[str, ...] = ()
        self.pending_import_module: Optional[str] = None
        self._last_emitted: Optional[str] = None
        # name -> {"defaults": expr, "kwdefaults": expr} recorded from
        # SET_FUNCTION_ATTRIBUTE so headers can render default values.
        self.function_attributes: Dict[str, Dict[str, str]] = {}
        self.class_bases: Dict[str, List[str]] = {}
        self._unpack_counter = 0
        self._after_pop_jump_true = False

    def reset(self) -> None:
        self.stack.clear()
        self.pending_kw_names = ()
        self.pending_import_module = None
        self._last_emitted = None
        self.function_attributes = {}
        self.class_bases = {}
        self._unpack_counter = 0
        self._after_pop_jump_true = False

    def _dedupe_stmt(self, stmt: Optional[str]) -> Optional[str]:
        if stmt is None:
            return None
        cleaned = stmt.strip()
        if not cleaned:
            return None
        if cleaned == self._last_emitted:
            return None
        self._last_emitted = cleaned
        return cleaned

    def _push(self, expr: str, *, origin: str, kind: str = "expr", is_temp: bool = True, module: Optional[str] = None, name: Optional[str] = None, code_name: Optional[str] = None) -> None:
        self.stack.push(expr, origin=origin, is_temp=is_temp, kind=kind, import_module=module, import_name=name, code_name=code_name)

    def _pop(self) -> StackEntry:
        return self.stack.pop()

    def _pop_many(self, count: int) -> List[StackEntry]:
        items = [self._pop() for _ in range(max(0, count))]
        items.reverse()
        return items

    def _looks_like_augassign(self, name: str, value: str) -> Optional[str]:
        # Repair "(target += rhs)" stored back into target.
        if value.startswith(f"({name} ") and value.endswith(")"):
            inner = value[1:-1].strip()
            rest = inner[len(name):].strip()
            if rest[:2] in {
                "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
            } or rest[:3] in {"//=", "**=", "<<=", ">>=", "@="}:
                return inner
        return None

    def process_instruction(self, instr: Any) -> Optional[str]:
        try:
            opname = instr.opname

            if opname in SKIP_OPS:
                return None

            if opname in {
                "LOAD_FAST_LOAD_FAST",
                "LOAD_FAST_BORROW_LOAD_FAST_BORROW",
            }:
                self._handle_load_pair(instr)
                return None

            if opname == "STORE_FAST_LOAD_FAST":
                return self._dedupe_stmt(
                    self._handle_store_fast_load_fast(instr)
                )

            if opname == "STORE_FAST_STORE_FAST":
                return self._dedupe_stmt(
                    self._handle_store_fast_store_fast(instr)
                )

            if opname == "COPY":
                self.stack.copy(int(instr.arg or 1))
                return None

            if opname == "SWAP":
                self.stack.swap(int(instr.arg or 2))
                return None

            if opname in LOAD_OPS:
                self._handle_load(instr)
                return None

            if opname in UNARY_SYMBOLS:
                self._handle_unary(instr)
                return None

            if opname in BINARY_SYMBOLS:
                self._handle_binary(instr)
                return None

            if opname == "BINARY_OP":
                self._handle_binary_op(instr)
                return None

            if opname in {"COMPARE_OP", "IS_OP", "CONTAINS_OP"}:
                self._handle_compare(instr)
                return None

            if opname == "KW_NAMES":
                self._handle_kw_names(instr)
                return None

            if opname in {
                "BUILD_TUPLE",
                "BUILD_LIST",
                "BUILD_SET",
                "BUILD_MAP",
                "BUILD_CONST_KEY_MAP",
                "BUILD_STRING",
                "BUILD_SLICE",
                "BUILD_TUPLE_UNPACK",
                "BUILD_LIST_UNPACK",
                "BUILD_MAP_UNPACK",
                "BUILD_MAP_UNPACK_WITH_CALL",
                "BUILD_INTERPOLATION",
                "BUILD_TEMPLATE",
            }:
                self._handle_build(instr)
                return None

            if opname in {
                "LIST_EXTEND", "SET_UPDATE", "DICT_UPDATE", "DICT_MERGE",
            }:
                self._handle_container_extend(instr)
                return None

            if opname in {
                "CALL_FUNCTION", "CALL_METHOD", "CALL", "CALL_KW",
                "CALL_FUNCTION_KW", "CALL_FUNCTION_EX",
            }:
                self._handle_call(instr)
                return None

            if opname in {"CALL_INTRINSIC_1", "CALL_INTRINSIC_2"}:
                return self._dedupe_stmt(self._handle_intrinsic(instr))

            if opname == "MAKE_FUNCTION":
                self._handle_make_function(instr)
                return None

            if opname == "SET_FUNCTION_ATTRIBUTE":
                self._handle_set_function_attribute(instr)
                return None

            if opname in STORE_OPS:
                return self._dedupe_stmt(self._handle_store(instr))

            if opname in {
                "DELETE_FAST", "DELETE_NAME", "DELETE_GLOBAL",
                "DELETE_ATTR", "DELETE_SUBSCR", "DELETE_DEREF",
            }:
                return self._dedupe_stmt(self._handle_delete(instr))

            if opname == "BINARY_SUBSCR":
                self._handle_subscr()
                return None

            if opname == "BINARY_SLICE":
                self._handle_binary_slice()
                return None

            if opname == "STORE_SLICE":
                return self._dedupe_stmt(self._handle_store_slice())

            if opname in {"UNPACK_SEQUENCE", "UNPACK_EX"}:
                return self._dedupe_stmt(self._handle_unpack(instr))

            if opname == "RETURN_VALUE":
                return self._dedupe_stmt(self._handle_return())

            if opname == "RETURN_CONST":
                if instr.argval is None:
                    return None
                return self._dedupe_stmt(
                    f"return {safe_repr(instr.argval)}"
                )

            if opname == "POP_TOP":
                return self._dedupe_stmt(self._handle_pop_top())

            if opname in {
                "FORMAT_VALUE", "FORMAT_SIMPLE", "FORMAT_WITH_SPEC",
                "CONVERT_VALUE",
            }:
                self._handle_format_value(instr)
                return None

            if opname in {"LIST_APPEND", "SET_ADD", "MAP_ADD"}:
                self._handle_comprehension_append(instr)
                return None

            if opname == "SEND":
                # Await/yield-from machinery: pop the sent value, keep
                # the await/yield-from expression as the result.
                top = self.stack.peek_at(1)
                below = self.stack.peek_at(2)
                if below is not None and below.kind == "await":
                    self._pop()
                elif top is not None and top.kind != "await":
                    self._handle_yield(instr)
                return None

            if opname in {"YIELD_VALUE", "YIELD_FROM"}:
                top = self.stack.peek_at(1)
                if top is not None and top.kind == "await":
                    return None
                self._handle_yield(instr)
                return None

            if opname == "RAISE_VARARGS":
                return self._dedupe_stmt(self._handle_raise(instr))

            if opname == "IMPORT_NAME":
                self._handle_import(instr)
                return None

            if opname == "IMPORT_FROM":
                self._handle_import_from(instr)
                return None

            if opname == "IMPORT_STAR":
                return self._dedupe_stmt(self._handle_import_star())

            if opname in {
                "LOAD_SUPER_ATTR", "LOAD_ZERO_SUPER_ATTR",
                "LOAD_ZERO_SUPER_METHOD", "LOAD_SUPER_METHOD",
            }:
                self._handle_load_super_attr(instr)
                return None

            if opname in {"BEFORE_WITH", "BEFORE_ASYNC_WITH"}:
                self._handle_before_with(instr)
                return None

            if opname in {"GET_AWAITABLE", "GET_YIELD_FROM_ITER"}:
                entry = self._pop()
                prefix = (
                    "await" if opname == "GET_AWAITABLE" else "yield from"
                )
                self._push(
                    f"{prefix} {entry.expr}", origin=opname,
                    kind="await", is_temp=False,
                )
                return None

            if opname == "GET_ITER":
                self._handle_get_iter()
                return None

            if opname == "FOR_ITER":
                iterable = None
                top = self.stack.peek_at(1)
                if top is not None and top.kind == "iterator":
                    iterable = top.expr
                self._handle_for_iter()
                return _marker("for", instr.offset, iterable or "",
                               _jump_target(instr), "")

            if opname in {"END_FOR", "POP_ITER"}:
                self._handle_end_for(instr)
                return None

            if opname == "PUSH_EXC_INFO":
                self._push(
                    "_exc_info", origin=opname, kind="exception",
                    is_temp=True,
                )
                return None

            if opname == "POP_EXCEPT":
                top = self.stack.peek_at(1)
                if top is not None and top.kind == "exception":
                    self._pop()
                return None

            if opname in {"CHECK_EXC_MATCH", "CHECK_EG_MATCH"}:
                self._handle_check_exc_match()
                return None

            if opname == "TO_BOOL":
                return None

            if opname == "GET_LEN":
                value = self._pop().expr
                self._push(f"len({value})", origin=opname, kind="call")
                # match statements compare against the subject below;
                # keep the subject available under the length.
                return None

            if opname == "MATCH_CLASS":
                self._handle_match_class(instr)
                return None

            if opname in {
                "POP_JUMP_IF_TRUE", "POP_JUMP_IF_FALSE",
                "POP_JUMP_IF_NONE", "POP_JUMP_IF_NOT_NONE",
                "POP_JUMP_FORWARD_IF_TRUE", "POP_JUMP_FORWARD_IF_FALSE",
                "POP_JUMP_BACKWARD_IF_TRUE", "POP_JUMP_BACKWARD_IF_FALSE",
                "POP_JUMP_FORWARD_IF_NONE", "POP_JUMP_FORWARD_IF_NOT_NONE",
                "POP_JUMP_BACKWARD_IF_NONE", "POP_JUMP_BACKWARD_IF_NOT_NONE",
            }:
                # Conditional jumps pop the condition; modelling the
                # pop keeps the flattened stack aligned for the
                # statements that follow.  The condition itself is
                # kept in a structure marker so the block pass can
                # rebuild if/while around the statements it guards.
                condition = self._pop().expr if self.stack else None
                self._after_pop_jump_true = opname.endswith("IF_TRUE")
                target = _jump_target(instr)
                if condition is None or _MARKER_UNSAFE.search(condition):
                    return None
                if target is not None and target <= instr.offset:
                    # Backward conditional jump: the loop back edge of a
                    # while/for body (3.12+ compiles the test at the
                    # bottom).  It closes the block; the guard is the
                    # forward test at the top.
                    return _marker("jump", instr.offset, condition,
                                   target, "back")
                sense = "true" if self._after_pop_jump_true else "false"
                if "IF_NONE" in opname or "IF_NOT_NONE" in opname:
                    sense = "none" if opname.endswith("IF_NONE") \
                        else "not_none"
                return _marker(
                    "if", instr.offset, condition, target, sense)

            if _is_jump_instruction(instr):
                target = _jump_target(instr)
                if target is not None and (
                        instr.opname.startswith(
                            ("JUMP_FORWARD", "JUMP_BACKWARD"))
                        or instr.opname in ("JUMP", "JUMP_ABSOLUTE")):
                    # 3.14 renamed JUMP_FORWARD to plain JUMP; 3.9/3.10
                    # use JUMP_ABSOLUTE, whose direction follows from
                    # the target address.
                    if instr.opname == "JUMP_ABSOLUTE":
                        direction = ("back" if target <= instr.offset
                                     else "fwd")
                    else:
                        direction = ("back" if instr.opname.startswith(
                            "JUMP_BACKWARD") else "fwd")
                    return _marker("jump", instr.offset, "", target,
                                   direction)
                return None

            return None
        except Exception:
            return None


    def _handle_load(self, instr: Any) -> None:
        opname = instr.opname

        if opname == "LOAD_CONST":
            value = instr.argval
            if value is None:
                self._push("None", origin=opname, kind="literal", is_temp=False)
            elif isinstance(value, bool):
                self._push("True" if value else "False", origin=opname, kind="literal", is_temp=False)
            elif isinstance(value, str):
                self._push(repr(value), origin=opname, kind="literal", is_temp=False)
            elif isinstance(value, (int, float, complex, bytes)):
                self._push(repr(value), origin=opname, kind="literal", is_temp=False)
            elif isinstance(value, tuple):
                self._push("(" + ", ".join(repr(v) for v in value) + ("," if len(value) == 1 else "") + ")", origin=opname, kind="literal", is_temp=False)
            elif isinstance(value, frozenset):
                items = ", ".join(repr(v) for v in value)
                self._push(f"frozenset({{{items}}})", origin=opname, kind="literal", is_temp=False)
            elif _is_code_like(value):
                name = self.code_names.get(
                    id(value), sanitize_identifier(value.co_name, "code")
                )
                self._push(
                    f"<code object {name}>",
                    origin=opname, kind="code", is_temp=False,
                    code_name=name,
                )
            else:
                self._push(safe_repr(value), origin=opname, kind="literal", is_temp=False)

        elif opname == "LOAD_SMALL_INT":
            # Python 3.14: the oparg itself is the integer value.
            self._push(
                repr(int(instr.arg or 0)), origin=opname,
                kind="literal", is_temp=False,
            )

        elif opname == "LOAD_COMMON_CONSTANT":
            # Python 3.14: argrepr names the constant (AssertionError,
            # NotImplementedError, tuple, all, any).  An AssertionError
            # loaded right after POP_JUMP_IF_TRUE is the assert
            # failure path, not an unconditional raise.
            kind = "name"
            if (
                self._after_pop_jump_true
                and safe_str(instr.argrepr) == "AssertionError"
            ):
                kind = "assert_exc"
            self._after_pop_jump_true = False
            self._push(
                safe_str(instr.argrepr), origin=opname,
                kind=kind, is_temp=False,
            )

        elif opname == "LOAD_SPECIAL":
            # Python 3.14 with-statement: pop the manager, push its
            # __enter__/__exit__ (etc.) bound method.  The real stack
            # also carries a NULL/self slot, which this model skips.
            obj = self._pop()
            attr = safe_str(instr.argrepr)
            self._push(
                f"{obj.expr}.{attr}", origin=opname,
                kind="attr", is_temp=False,
            )

        elif opname in {
            "LOAD_FAST",
            "LOAD_FAST_BORROW",
            "LOAD_NAME",
            "LOAD_GLOBAL",
            "LOAD_DEREF",
            "LOAD_CLOSURE",
            "LOAD_CLASSDEREF",
            "LOAD_FAST_AND_CLEAR",
            "LOAD_FAST_CHECK",
            "LOAD_FROM_DICT_OR_GLOBALS",
            "LOAD_FROM_DICT_OR_DEREF",
        }:
            text = self._normalize_loaded_name(instr)
            self._push(text, origin=opname, kind="name", is_temp=False)

        elif opname in {"LOAD_ATTR", "LOAD_METHOD"}:
            obj = self._pop()
            # argval is the plain attribute name; argrepr may carry a
            # " + NULL|self" method-call suffix in 3.12+.
            attr = safe_str(instr.argval) if isinstance(
                instr.argval, str
            ) else safe_str(instr.argrepr).split(" + ")[0]
            expr = f"{obj.expr}.{attr}"
            self._push(expr, origin=opname, kind="attr", is_temp=False)

        elif opname == "LOAD_BUILD_CLASS":
            self._push("__build_class__", origin=opname, kind="name", is_temp=False)
        elif opname == "LOAD_ASSERTION_ERROR":
            # Up to 3.12 the assert failure path loads AssertionError
            # with this opcode (3.14 uses LOAD_COMMON_CONSTANT); mark
            # it the same way so the raise is folded away instead of
            # being emitted as a stray exception.
            kind = "assert_exc" if self._after_pop_jump_true else "name"
            self._after_pop_jump_true = False
            self._push("AssertionError", origin=opname, kind=kind, is_temp=False)
        elif opname == "LOAD_LOCALS":
            self._push("locals()", origin=opname, kind="call", is_temp=False)
        else:
            self._push(f"<{opname}>", origin=opname)

    def _normalize_loaded_name(self, instr: Any) -> str:
        text = safe_str(instr.argval if instr.argval is not None else instr.argrepr)
        text = text.replace("NULL + ", "").replace("NULL+", "").strip()
        if text == ".0":
            # Comprehension/genexpr iterator parameter.
            return "_iterable"
        if text and not text.isidentifier():
            text = sanitize_identifier(text, "_synthetic")
        return text

    def _pair_names(self, instr: Any) -> Tuple[str, str]:
        value = instr.argval
        if isinstance(value, tuple) and len(value) == 2:
            return safe_str(value[0]), safe_str(value[1])
        parts = [
            part.strip()
            for part in safe_str(instr.argrepr).split(",")
            if part.strip()
        ]
        if len(parts) >= 2:
            return parts[0], parts[1]
        name = parts[0] if parts else "_pair"
        return name, name

    def _handle_load_pair(self, instr: Any) -> None:
        first, second = self._pair_names(instr)
        self._push(first, origin=instr.opname, kind="name", is_temp=False)
        self._push(second, origin=instr.opname, kind="name", is_temp=False)

    def _handle_store_fast_load_fast(self, instr: Any) -> Optional[str]:
        store_name, load_name = self._pair_names(instr)
        value = self._pop().expr
        self._push(load_name, origin=instr.opname, kind="name", is_temp=False)
        if value == load_name and store_name == load_name:
            return None
        return f"{store_name} = {value}"

    def _handle_store_fast_store_fast(self, instr: Any) -> Optional[str]:
        first, second = self._pair_names(instr)
        # TOS is stored into the first named local, TOS1 into the second.
        value_first = self._pop().expr
        value_second = self._pop().expr
        return f"{first} = {value_first}; {second} = {value_second}"

    def _handle_make_function(self, instr: Any) -> None:
        # Up to 3.12 the defaults/kwdefaults/annotations/closure
        # objects sit on the stack below the code object, selected by
        # MAKE_FUNCTION's oparg bits (3.13+ moved them to
        # SET_FUNCTION_ATTRIBUTE).  Pop them in reverse push order so
        # the code object ends up on top and parameter defaults reach
        # the signature; without this they are dropped and the header
        # renders required parameters where defaults existed.
        flags = int(instr.arg or 0)
        entry = self._pop()
        if self.version < (3, 11) and entry.kind == "literal":
            # 3.9/3.10 push the qualname string above the code object
            # (dropped again in 3.11); without skipping it the
            # function would be named after that string.
            below = self.stack.peek_at(1)
            if below is not None and below.kind == "code":
                entry = self._pop()
        extras: Dict[str, StackEntry] = {}
        for bit, key in (
            (0x08, "closure"),
            (0x04, "annotations"),
            (0x02, "kwdefaults"),
            (0x01, "defaults"),
        ):
            if flags & bit:
                extras[key] = self._pop()
        name = entry.code_name or sanitize_identifier(
            entry.expr.strip("<> ").replace("code object ", ""), "func"
        )
        if "defaults" in extras:
            self.function_attributes.setdefault(name, {})[
                "defaults"
            ] = extras["defaults"].expr
        if "kwdefaults" in extras:
            self.function_attributes.setdefault(name, {})[
                "kwdefaults"
            ] = extras["kwdefaults"].expr
        kind = "compfunc" if name.startswith(
            ("genexpr", "listcomp", "setcomp", "dictcomp")
        ) else "name"
        self._push(name, origin=instr.opname, kind=kind, is_temp=False)

    def _handle_set_function_attribute(self, instr: Any) -> None:
        func = self._pop()
        attr = self._pop()
        arg = int(instr.arg or 0)
        # defaults (1) / kwdefaults (2) are rendered into the header;
        # annotations/closure/annotate need no stack-visible residue.
        if arg == 1:
            self.function_attributes.setdefault(func.expr, {})[
                "defaults"
            ] = attr.expr
        elif arg == 2:
            self.function_attributes.setdefault(func.expr, {})[
                "kwdefaults"
            ] = attr.expr
        self.stack.push(
            func.expr, origin=instr.opname, is_temp=False, kind=func.kind,
            code_name=func.code_name,
        )

    def _handle_load_super_attr(self, instr: Any) -> None:
        attr = safe_str(instr.argval) if isinstance(
            instr.argval, str
        ) else safe_str(instr.argrepr).split(" + ")[0]
        if instr.opname == "LOAD_SUPER_ATTR":
            # Stack: super, __class__, self -> super().attr
            self._pop()
            self._pop()
            self._pop()
        elif instr.opname in (
            "LOAD_ZERO_SUPER_ATTR", "LOAD_ZERO_SUPER_METHOD",
        ):
            # Stack: __class__, self (implicit) -> super().attr; the
            # two implicit entries are not on this modelled stack in
            # every compiler version, so only pop what is present
            # above an expression boundary marker if it looks like
            # the class cell.
            top = self.stack.peek_at(1)
            if top is not None and top.expr in ("__class__", "self"):
                self._pop()
                top = self.stack.peek_at(1)
                if top is not None and top.expr in ("__class__", "self"):
                    self._pop()
        else:  # LOAD_SUPER_METHOD: super, __class__, self
            self._pop()
            self._pop()
            self._pop()
        self._push(
            f"super().{attr}", origin=instr.opname,
            kind="attr", is_temp=False,
        )

    def _handle_before_with(self, instr: Any) -> None:
        manager = self._pop().expr
        if instr.opname == "BEFORE_ASYNC_WITH":
            self._push(
                f"{manager}.__aexit__", origin=instr.opname, kind="attr",
                is_temp=False,
            )
            self._push(
                f"await {manager}.__aenter__()",
                origin=instr.opname, kind="call", is_temp=False,
            )
        else:
            self._push(
                f"{manager}.__exit__", origin=instr.opname, kind="attr",
                is_temp=False,
            )
            self._push(
                f"{manager}.__enter__()",
                origin=instr.opname, kind="call", is_temp=False,
            )

    def _handle_get_iter(self) -> None:
        entry = self._pop()
        self._push(
            entry.expr, origin="GET_ITER", kind="iterator",
            is_temp=False,
        )

    def _handle_for_iter(self) -> None:
        top = self.stack.peek_at(1)
        if top is not None and (
            top.kind == "iterator" or top.expr == "_iterable"
        ):
            # Flattened loop body runs once; bind the first item so
            # types stay right even though iteration is not rebuilt.
            self._push(
                f"next(iter({top.expr}), None)",
                origin="FOR_ITER", kind="iter_item", is_temp=True,
            )

    def _handle_end_for(self, instr: Any) -> None:
        top = self.stack.peek_at(1)
        if top is not None and top.kind in ("iterator", "iter_item"):
            self._pop()

    def _handle_check_exc_match(self) -> None:
        exc_type = self._pop().expr
        exc = self._pop()
        subject = "_exc_info" if exc.kind == "exception" else exc.expr
        self._push(
            f"isinstance({subject}, {exc_type})",
            origin="CHECK_EXC_MATCH", kind="expr", is_temp=True,
        )

    def _handle_match_class(self, instr: Any) -> None:
        keys = self._pop().expr
        cls = self._pop().expr
        subject = self._pop().expr
        self._push(
            f"isinstance({subject}, {cls})",
            origin=instr.opname, kind="expr", is_temp=True,
        )

    def _handle_intrinsic(self, instr: Any) -> Optional[str]:
        name = safe_str(instr.argrepr)
        if instr.opname == "CALL_INTRINSIC_2":
            second = self._pop().expr
            first = self._pop().expr
            self._push(first, origin=instr.opname, kind="expr")
            return None
        value = self._pop().expr
        if name == "INTRINSIC_LIST_TO_TUPLE":
            self._push(f"tuple({value})", origin=instr.opname, kind="call")
        elif name == "INTRINSIC_UNARY_POSITIVE":
            self._push(f"(+{value})", origin=instr.opname, kind="expr")
        elif name == "INTRINSIC_IMPORT_STAR":
            module = value
            return f"from {module} import *"
        elif name == "INTRINSIC_PRINT":
            return f"print({value})"
        elif name == "INTRINSIC_STOPITERATION_ERROR":
            # Exception-handler residue in generator bodies; flattened
            # emission must not turn it into an unconditional raise.
            self._push(value, origin=instr.opname, kind="exception")
        else:
            self._push(value, origin=instr.opname, kind="expr")
        return None

    def _handle_container_extend(self, instr: Any) -> None:
        # [10, 20, 30] compiles to BUILD_LIST 0 + LOAD_CONST tuple +
        # LIST_EXTEND in 3.12+; {**a} / {*a} use the DICT/SET forms.
        update = self._pop().expr
        base = self._pop().expr
        opname = instr.opname
        if opname == "LIST_EXTEND":
            if base == "[]":
                expr = f"list({update})"
            else:
                expr = f"({base} + list({update}))"
        elif opname == "SET_UPDATE":
            if base in ("set()", "{}"):
                expr = f"set({update})"
            else:
                expr = f"({base} | set({update}))"
        else:  # DICT_UPDATE / DICT_MERGE
            if base == "{}":
                expr = f"dict({update})"
            else:
                expr = f"{{**{base}, **{update}}}"
        self._push(expr, origin=opname, kind="expr", is_temp=False)

    def _handle_binary_slice(self) -> None:
        stop = self._pop().expr
        start = self._pop().expr
        obj = self._pop().expr
        self._push(
            f"{obj}[{start}:{stop}]", origin="BINARY_SLICE",
            kind="expr", is_temp=False,
        )

    def _handle_store_slice(self) -> Optional[str]:
        stop = self._pop().expr
        start = self._pop().expr
        obj = self._pop().expr
        value = self._pop().expr
        return f"{obj}[{start}:{stop}] = {value}"

    def _handle_unary(self, instr: dis.Instruction) -> None:
        symbol = UNARY_SYMBOLS.get(instr.opname)
        if symbol is None:
            self._push(f"<{instr.opname}>", origin=instr.opname)
            return
        value = self._pop()
        expr = f"not {value.expr}" if symbol == "not" else f"({symbol}{value.expr})"
        self._push(expr, origin=instr.opname, kind="expr", is_temp=True)

    def _handle_binary(self, instr: dis.Instruction) -> None:
        symbol = BINARY_SYMBOLS.get(instr.opname)
        if symbol is None:
            self._push(f"<{instr.opname}>", origin=instr.opname)
            return
        right = self._pop()
        left = self._pop()
        self._push(f"({left.expr} {symbol} {right.expr})", origin=instr.opname, kind="expr", is_temp=True)

    def _handle_binary_op(self, instr: Any) -> None:
        symbol = safe_str(instr.argrepr).strip()
        if not symbol:
            try:
                symbol = dis._nb_ops[int(instr.arg or 0)][1]  # type: ignore[attr-defined]
            except Exception:
                symbol = "?"
        right = self._pop()
        left = self._pop()
        if symbol == "[]":
            # Python 3.14 replaced BINARY_SUBSCR with BINARY_OP [].
            self._push(
                f"{left.expr}[{right.expr}]", origin=instr.opname,
                kind="expr", is_temp=False,
            )
            return
        self._push(f"({left.expr} {symbol} {right.expr})", origin=instr.opname, kind="expr", is_temp=True)

    def _handle_compare(self, instr: Any) -> None:
        right = self._pop()
        left = self._pop()
        if instr.opname == "COMPARE_OP":
            # argval is the plain symbol; argrepr may be "bool(==)"
            # in 3.12+ when the result feeds a conditional jump.
            op = safe_str(instr.argval) if instr.argval in (
                "<", "<=", "==", "!=", ">", ">=",
            ) else safe_str(instr.argrepr).removeprefix(
                "bool("
            ).removesuffix(")")
        elif instr.opname == "IS_OP":
            op = "is not" if int(instr.arg or 0) else "is"
        elif instr.opname == "CONTAINS_OP":
            op = "not in" if int(instr.arg or 0) else "in"
        else:
            op = "?"
        self._push(f"({left.expr} {op} {right.expr})", origin=instr.opname, kind="expr", is_temp=True)

    def _handle_unpack(self, instr: Any) -> Optional[str]:
        count = int(instr.arg or 0)
        value = self._pop().expr
        self._unpack_counter += 1
        prefix = f"_u{self._unpack_counter}_"
        if instr.opname == "UNPACK_SEQUENCE":
            targets = [f"{prefix}{i}" for i in range(count)]
        else:
            before = count & 0xFF
            after = count >> 8
            targets = (
                [f"{prefix}{i}" for i in range(before)]
                + [f"*{prefix}rest"]
                + [f"{prefix}{before + i}" for i in range(after)]
            )
        # Following STOREs pop items in source order, so push the
        # temporaries reversed (first target on top).
        for target in reversed(targets):
            self._push(
                target.lstrip("*"), origin=instr.opname,
                kind="name", is_temp=True,
            )
        return f"{', '.join(targets)} = {value}"

    def _handle_build(self, instr: Any) -> None:
        opname = instr.opname
        argc = int(instr.arg or 0)

        if opname == "BUILD_TUPLE":
            items = [self._pop().expr for _ in range(argc)][::-1]
            expr = f"({', '.join(items)}{',' if argc == 1 else ''})"
        elif opname == "BUILD_LIST":
            items = [self._pop().expr for _ in range(argc)][::-1]
            expr = f"[{', '.join(items)}]"
        elif opname == "BUILD_SET":
            items = [self._pop().expr for _ in range(argc)][::-1]
            expr = f"{{{', '.join(items)}}}"
        elif opname == "BUILD_MAP":
            items = [self._pop().expr for _ in range(argc * 2)][::-1]
            pairs = []
            for i in range(0, len(items), 2):
                key = items[i]
                val = items[i + 1] if i + 1 < len(items) else "None"
                pairs.append(f"{key}: {val}")
            expr = "{" + ", ".join(pairs) + "}"
        elif opname == "BUILD_CONST_KEY_MAP":
            keys_entry = self._pop().expr
            keys = _split_top_level(keys_entry)
            values = [self._pop().expr for _ in range(argc)][::-1]
            pairs = [f"{keys[i]}: {values[i]}" for i in range(min(len(keys), len(values)))]
            expr = "{" + ", ".join(pairs) + "}"
        elif opname == "BUILD_STRING":
            parts = [self._pop().expr for _ in range(argc)][::-1]
            expr = f'"".join([{", ".join(parts)}])'
        elif opname == "BUILD_SLICE":
            if argc == 3:
                step = self._pop().expr
                stop = self._pop().expr
                start = self._pop().expr
                expr = f"slice({start}, {stop}, {step})"
            else:
                stop = self._pop().expr
                start = self._pop().expr
                expr = f"slice({start}, {stop})"
        elif opname == "BUILD_TUPLE_UNPACK":
            items = [self._pop().expr for _ in range(argc)][::-1]
            expr = "(" + ", ".join(items) + ")"
        elif opname == "BUILD_LIST_UNPACK":
            items = [self._pop().expr for _ in range(argc)][::-1]
            expr = "[" + ", ".join(items) + "]"
        elif opname in {"BUILD_MAP_UNPACK", "BUILD_MAP_UNPACK_WITH_CALL"}:
            items = [self._pop().expr for _ in range(argc)][::-1]
            expr = "{" + ", ".join(items) + "}"
        elif opname == "BUILD_INTERPOLATION":
            # Python 3.14 t-strings: stack is value, expression text
            # (plus conversion/format-spec entries when arg flags say
            # so).  Render a compilable Interpolation(...) call.
            expr_text = self._pop().expr
            value = self._pop().expr
            expr = (
                "__import__('string.templatelib', "
                f"fromlist=['Interpolation']).Interpolation({value}, "
                f"{expr_text})"
            )
        elif opname == "BUILD_TEMPLATE":
            interpolations = self._pop().expr
            strings = self._pop().expr
            expr = (
                "__import__('string.templatelib', "
                f"fromlist=['Template']).Template({strings}, "
                f"*{interpolations})"
            )
        else:
            expr = f"<{opname}>"
        self._push(expr, origin=opname, kind="expr", is_temp=False)

    def _handle_kw_names(self, instr: Any) -> None:
        value = instr.argval
        if isinstance(value, tuple):
            self.pending_kw_names = tuple(str(x) for x in value)
        else:
            self.pending_kw_names = ()

    def _handle_call(self, instr: Any) -> None:
        opname = instr.opname
        argc = int(instr.arg or 0)

        if opname in {"CALL_FUNCTION", "CALL_METHOD", "CALL"}:
            if argc == 0:
                # Assert failure: AssertionError, message in the
                # self slot, CALL 0.
                top = self.stack.peek_at(1)
                below = self.stack.peek_at(2)
                if (
                    top is not None
                    and below is not None
                    and below.kind == "assert_exc"
                ):
                    message = self._pop().expr
                    exc = self._pop().expr
                    self._push(
                        f"{exc}({message})", origin=opname,
                        kind="assert_exc", is_temp=False,
                    )
                    return
                # Decorator application passes the function/class in
                # the self slot: stack is decorator, function.
                if (
                    top is not None
                    and below is not None
                    and top.origin in ("MAKE_FUNCTION", "BUILD_CLASS")
                    and below.kind in ("name", "attr", "call")
                ):
                    argument = self._pop().expr
                    func = self._pop().expr
                    self._push(
                        f"{func}({argument})", origin=opname,
                        kind="call", is_temp=False,
                    )
                    return
                # Comprehension/genexpr creation passes the iterator
                # in the self slot: stack is compfunc, iterator.
                top = self.stack.peek_at(1)
                below = self.stack.peek_at(2)
                if (
                    top is not None
                    and below is not None
                    and below.kind == "compfunc"
                    and top.kind == "iterator"
                ):
                    iterable = self._pop().expr
                    func = self._pop().expr
                    self._push(
                        f"{func}(iter({iterable}))", origin=opname,
                        kind="call", is_temp=False,
                    )
                    return
            args = [self._pop().expr for _ in range(argc)][::-1]
            func_entry = self._pop()
            func = func_entry.expr

            if func == "__build_class__" and args:
                # __build_class__(body, name, *bases): record bases for
                # the class header, push the class name itself.
                self.class_bases[args[0]] = args[2:]
                self.pending_kw_names = ()
                self._push(
                    args[0], origin="BUILD_CLASS", kind="name",
                    is_temp=False,
                )
                return

            if self.pending_kw_names:
                kwcount = min(len(self.pending_kw_names), len(args))
                pos_args = args[:-kwcount] if kwcount else args
                kw_values = args[-kwcount:] if kwcount else []
                kw_parts = [f"{k}={v}" for k, v in zip(self.pending_kw_names, kw_values)]
                args = pos_args + kw_parts
            self.pending_kw_names = ()

            self._push(f"{func}({', '.join(args)})", origin=opname, kind="call", is_temp=False)
            return

        if opname in {"CALL_KW", "CALL_FUNCTION_KW"}:
            # 3.13+: keyword names tuple is on top of the stack,
            # argc counts positional + keyword arguments.
            names_entry = self._pop().expr
            args = [self._pop().expr for _ in range(argc)][::-1]
            func = self._pop().expr
            try:
                names_value = ast.literal_eval(names_entry)
                names = [str(n) for n in names_value]
            except Exception:
                names = [
                    n.strip().strip("'\"")
                    for n in _split_top_level(names_entry)
                ]
            kwcount = min(len(names), len(args))
            pos_args = args[:-kwcount] if kwcount else args
            kw_values = args[-kwcount:] if kwcount else []
            kw_parts = [f"{k}={v}" for k, v in zip(names, kw_values)]
            self.pending_kw_names = ()
            self._push(f"{func}({', '.join(pos_args + kw_parts)})", origin=opname, kind="call", is_temp=False)
            return

        if opname == "CALL_FUNCTION_EX":
            # Stack: callable, args tuple[, kwargs dict].  Python
            # 3.14 always pushes the kwargs dict (possibly empty).
            flags = int(instr.arg or 0)
            if flags & 1 or self.version >= (3, 14):
                kwarg = self._pop().expr
                stararg = self._pop().expr
                func = self._pop().expr
                if kwarg == "{}":
                    expr = f"{func}(*{stararg})"
                else:
                    expr = f"{func}(*{stararg}, **{kwarg})"
            else:
                stararg = self._pop().expr
                func = self._pop().expr
                expr = f"{func}(*{stararg})"
            self.pending_kw_names = ()
            self._push(expr, origin=opname, kind="call", is_temp=False)
            return

        self._push(f"<{opname}>", origin=opname, kind="call", is_temp=False)

    def _maybe_store_import(self, opname: str, name: str, value: str, kind: str, module: Optional[str], imported: Optional[str]) -> Optional[str]:
        if kind != "import" or not module:
            return None
        if opname not in {"STORE_FAST", "STORE_NAME", "STORE_GLOBAL", "STORE_DEREF"}:
            return None
        if imported:
            # IMPORT_FROM entry: from module import name [as alias]
            if name != imported:
                return f"from {module} import {imported} as {name}"
            return f"from {module} import {imported}"
        # IMPORT_NAME entry: import module [as alias].  For a dotted
        # module stored under its top-level name, plain ``import
        # os.path`` binds ``os`` exactly as the original did.
        if name == module or module.startswith(name + "."):
            return f"import {module}"
        return f"import {module} as {name}"

    def _handle_store(self, instr: Any) -> Optional[str]:
        entry = self._pop()
        value = entry.expr
        opname = instr.opname
        name = safe_str(instr.argval) if isinstance(
            instr.argval, str
        ) else safe_str(instr.argrepr)

        if value == "__build_class__":
            return None

        import_stmt = self._maybe_store_import(opname, name, value, entry.kind, entry.import_module, entry.import_name)
        if import_stmt:
            return import_stmt

        if opname in {
            "STORE_FAST", "STORE_NAME", "STORE_GLOBAL", "STORE_DEREF",
            "STORE_FAST_MAYBE_NULL",
        }:
            maybe_aug = self._looks_like_augassign(name, value)
            if maybe_aug:
                return maybe_aug
            return f"{name} = {value}"

        if opname == "STORE_ATTR":
            # Stack: value, obj (entry popped above is the object).
            obj = value
            stored = self._pop().expr
            maybe_aug = self._looks_like_augassign(
                f"{obj}.{name}", stored
            )
            if maybe_aug:
                return maybe_aug
            return f"{obj}.{name} = {stored}"

        if opname == "STORE_SUBSCR":
            # Stack: value, target, index (entry popped above is index).
            idx = value
            target = self._pop().expr
            stored = self._pop().expr
            annotation = self._annotation_target(target, idx)
            if annotation is not None:
                # Annotated assignment: __annotations__['x'] = int
                # becomes ``x: int`` (valid and behaviour-preserving
                # at module and class level; the raw dict write was a
                # NameError outside a function scope).
                return f"{annotation}: {stored}"
            maybe_aug = self._looks_like_augassign(
                f"{target}[{idx}]", stored
            )
            if maybe_aug:
                return maybe_aug
            return f"{target}[{idx}] = {stored}"

        return None

    def _annotation_target(
        self, target: str, index: str
    ) -> Optional[str]:
        """Return the annotated name for ``__annotations__['x']``."""
        if target.strip() != "__annotations__":
            return None
        try:
            name = ast.literal_eval(index.strip())
        except Exception:
            return None
        if not isinstance(name, str) or not name.isidentifier():
            return None
        return name

    def _handle_delete(self, instr: Any) -> Optional[str]:
        opname = instr.opname
        if opname in {
            "DELETE_FAST", "DELETE_NAME", "DELETE_GLOBAL",
            "DELETE_DEREF",
        }:
            name = safe_str(instr.argval) if isinstance(
                instr.argval, str
            ) else safe_str(instr.argrepr)
            return f"del {name}"
        if opname == "DELETE_ATTR":
            obj = self._pop().expr
            name = safe_str(instr.argval) if isinstance(
                instr.argval, str
            ) else safe_str(instr.argrepr)
            return f"del {obj}.{name}"
        if opname == "DELETE_SUBSCR":
            idx = self._pop().expr
            target = self._pop().expr
            return f"del {target}[{idx}]"
        return None

    def _handle_subscr(self) -> None:
        idx = self._pop().expr
        obj = self._pop().expr
        self._push(f"{obj}[{idx}]", origin="BINARY_SUBSCR", kind="expr", is_temp=False)

    def _handle_return(self) -> Optional[str]:
        if not self.stack:
            return None
        value = self._pop().expr
        if value == "None":
            return None
        return f"return {value}"

    def _handle_pop_top(self) -> Optional[str]:
        if not self.stack:
            return None
        entry = self._pop()
        value = entry.expr
        if entry.kind in ("import", "iterator", "iter_item", "exception"):
            return None
        if value in {"None", "__build_class__"} or "<code object" in value:
            return None
        return value

    def _handle_format_value(self, instr: Any) -> None:
        opname = instr.opname
        if opname == "FORMAT_SIMPLE":
            value = self._pop().expr
            self._push(
                f"str({value})", origin=opname, kind="call",
                is_temp=True,
            )
            return
        if opname == "FORMAT_WITH_SPEC":
            spec = self._pop().expr
            value = self._pop().expr
            self._push(
                f"format({value}, {spec})", origin=opname,
                kind="call", is_temp=True,
            )
            return
        if opname == "CONVERT_VALUE":
            value = self._pop().expr
            converter = {1: "str", 2: "repr", 3: "ascii"}.get(
                int(instr.arg or 0)
            )
            expr = f"{converter}({value})" if converter else value
            self._push(expr, origin=opname, kind="call", is_temp=True)
            return
        # FORMAT_VALUE (up to 3.13): the low two bits are the
        # conversion (0 none, 1 str, 2 repr, 3 ascii) and 0x04 says a
        # format spec is on the stack.  Reading the conversion from
        # the wrong bits turned f"{x!r}" into ascii() and made a
        # spec'd f-string a call of its value.
        flags = int(instr.arg or 0)
        spec = self._pop().expr if flags & 0x04 else None
        value = self._pop().expr
        conversion = {1: "str", 2: "repr", 3: "ascii"}.get(flags & 0x03)
        if conversion is not None:
            value = f"{conversion}({value})"
        if spec is not None:
            value = f"format({value}, {spec})"
        elif conversion is None:
            value = f"str({value})"
        self._push(value, origin=opname, kind="call", is_temp=True)

    def _handle_comprehension_append(self, instr: Any) -> None:
        # LIST_APPEND/SET_ADD pop the value; MAP_ADD pops value+key.
        # The container being built sits deeper in the flattened
        # stack and is not reconstructed (inlined comprehensions are
        # a named limitation), but popping keeps later calls aligned.
        pops = 2 if instr.opname == "MAP_ADD" else 1
        for _ in range(pops):
            if self.stack:
                self.stack.pop()

    def _handle_yield(self, instr: Any) -> None:
        if not self.stack:
            return
        value = self._pop().expr
        below = self.stack.peek_at(1)
        if (below is not None and below.kind == "await"
                and str(below.expr).startswith("await ")):
            # 3.9/3.10 compile ``await x`` as
            # GET_AWAITABLE; LOAD_CONST None; YIELD_FROM, so the value
            # popped above is that None.  Emitting "yield from None"
            # here is a syntax error inside an async function.
            self._pop()
            self._push(below.expr, origin=instr.opname, kind="await",
                       is_temp=False)
            return
        if instr.opname in ("YIELD_FROM", "SEND"):
            self._push(f"yield from {value}", origin=instr.opname, kind="expr", is_temp=False)
        else:
            self._push(f"yield {value}", origin=instr.opname, kind="expr", is_temp=False)

    def _handle_raise(self, instr: Any) -> Optional[str]:
        argc = int(instr.arg or 0)
        top = self.stack.peek_at(1)
        if argc >= 1 and top is not None and top.kind == "assert_exc":
            self._pop()
            return None
        if argc == 0:
            return "raise"
        if argc == 1:
            exc = self._pop().expr
            return f"raise {exc}"
        if argc == 2:
            cause = self._pop().expr
            exc = self._pop().expr
            return f"raise {exc} from {cause}"
        return "raise"

    def _handle_import(self, instr: Any) -> None:
        try:
            self._pop()
            self._pop()
        except Exception:
            pass
        module = normalize_module_name(instr.argval)
        self.pending_import_module = module
        # import_name=None marks a plain module import (vs IMPORT_FROM).
        self._push(module, origin="IMPORT_NAME", kind="import", is_temp=False, module=module, name=None)

    def _handle_import_from(self, instr: Any) -> None:
        name = safe_str(instr.argval) if isinstance(
            instr.argval, str
        ) else safe_str(instr.argrepr)
        top = self.stack.peek_at(1)
        module = (
            top.import_module
            if top is not None and top.kind == "import"
            else self.pending_import_module or self.stack.peek().expr
        )
        self._push(name, origin="IMPORT_FROM", kind="import", is_temp=False, module=module, name=name)

    def _handle_import_star(self) -> Optional[str]:
        entry = self._pop()
        module = entry.import_module or entry.expr
        return f"from {module} import *"


# ---------------------------------------------------------------------------
# Structured decompiler
# ---------------------------------------------------------------------------


class StructuredDecompiler:
    def __init__(
        self,
        code: Any,
        version: Optional[Tuple[int, int]] = None,
    ):
        self.code = code
        self.version = version or getattr(code, "marshal_version", None)
        self.output_lines: List[str] = []
        self.indent = 0
        self._comp_counter = 0
        # Unique names for <lambda>/<genexpr>/... code objects so the
        # emitted def and the MAKE_FUNCTION reference agree.
        self._code_names: Dict[int, str] = {}
        self._assign_code_names(code)

    def _assign_code_names(self, code: Any) -> None:
        seen_names: Dict[str, int] = {}
        for child in self._direct_code_children(code):
            if id(child) not in self._code_names:
                if child.co_name.startswith("<") and child.co_name != "<module>":
                    self._comp_counter += 1
                    base = sanitize_identifier(child.co_name, "comp")
                    self._code_names[id(child)] = (
                        f"{base}_{self._comp_counter}"
                    )
                else:
                    # Duplicate sibling definitions (property getter +
                    # setter, redefinitions): rename later defs so the
                    # first is not clobbered before its store runs.
                    base = sanitize_identifier(child.co_name, "func")
                    count = seen_names.get(base, 0) + 1
                    seen_names[base] = count
                    if count > 1:
                        self._code_names[id(child)] = f"{base}_{count}"
            self._assign_code_names(child)

    def _code_name(self, code: Any) -> str:
        return self._code_names.get(
            id(code), sanitize_identifier(code.co_name, "func")
        )

    def _inline_comprehensions(self, code, lines):
        """Inline pre-3.12 comprehension code objects at call sites."""
        inlined = set()
        for child in self._direct_code_children(code):
            if not self._is_comp_like(child):
                continue
            template = _comp_code_expression(
                child, self.version, self._code_names)
            if template is None:
                continue
            name = self._code_name(child)
            new_lines, replaced = [], False
            for line in lines:
                line, did = _replace_comp_call(line, name, template)
                replaced = replaced or did
                new_lines.append(line)
            if replaced:
                lines = new_lines
                inlined.add(name)
        return lines, inlined

    def decompile(self) -> str:
        self.output_lines = []
        self.indent = 0
        self._emit_code_object(self.code, is_root=True)
        return "\n".join(self.output_lines).rstrip() + "\n"

    def _emit_code_object(
        self,
        code: Any,
        is_root: bool = False,
        attributes: Optional[Dict[str, str]] = None,
    ) -> None:
        if is_root:
            lines, child_attrs = self._body_lines(code, kind="module")
            lines, inlined = self._inline_comprehensions(code, lines)
            # Children (classes/functions) are emitted before the
            # module body, but class bodies and default values run at
            # definition time and may use imported names: hoist the
            # module's import statements above them.
            imports = [
                line for line in lines
                if line.startswith(("import ", "from "))
                and " import " in line or line.startswith("import ")
            ]
            for line in imports:
                self._emit_line(line)
            for child in self._direct_code_children(code):
                if self._code_name(child) in inlined:
                    continue
                self._emit_code_object(
                    child, is_root=False,
                    attributes=child_attrs.get(self._code_name(child)),
                )
            if not lines:
                self._emit_line("pass")
            for line in lines:
                self._emit_line(line)
            return

        if self._is_class_like(code):
            bases = (attributes or {}).get("bases")
            class_name = sanitize_identifier(code.co_name, "Class")
            if bases:
                self._emit_line(f"class {class_name}({bases}):")
            else:
                self._emit_line(f"class {class_name}:")
            self.indent += 1
            lines, child_attrs = self._body_lines(code, kind="class")
            lines, inlined = self._inline_comprehensions(code, lines)
            emitted_any = False
            for child in self._direct_code_children(code):
                if child.co_name == "__annotate__":
                    # PEP 649 annotation function: synthesize the
                    # __annotations__ dict dataclasses etc. read.
                    annotations = self._class_annotations(child)
                    if annotations:
                        self._emit_line(
                            f"__annotations__ = {{{annotations}}}"
                        )
                        emitted_any = True
                    continue
                if self._code_name(child) in inlined:
                    continue
                self._emit_code_object(
                    child, is_root=False,
                    attributes=child_attrs.get(self._code_name(child)),
                )
                emitted_any = True
            for line in lines:
                self._emit_line(line)
                emitted_any = True
            if not emitted_any:
                self._emit_line("pass")
            self.indent -= 1
            return

        self._emit_line(self._function_header(code, attributes))
        self.indent += 1
        for declaration in self._scope_declarations(code):
            self._emit_line(declaration)
        lines, child_attrs = self._body_lines(code, kind="function")
        lines, inlined = self._inline_comprehensions(code, lines)
        emitted_any = False
        for child in self._direct_code_children(code):
            self._emit_code_object(
                child, is_root=False,
                attributes=child_attrs.get(self._code_name(child)),
            )
            emitted_any = True
        for line in lines:
            self._emit_line(line)
            emitted_any = True
        if not emitted_any:
            self._emit_line("pass")
        self.indent -= 1

    def _class_annotations(self, annotate_code: Any) -> str:
        pairs: List[str] = []
        lines, _ = self._body_lines(annotate_code, kind="function")
        for line in lines:
            match = re.fullmatch(
                r"__classdict__\[('(?:[^'\\]|\\.)*')\] = (.+)", line
            )
            if match:
                pairs.append(f"{match.group(1)}: {match.group(2)}")
        return ", ".join(pairs)

    def _scope_declarations(self, code: Any) -> List[str]:
        globals_: List[str] = []
        nonlocals_: List[str] = []
        freevars = set(getattr(code, "co_freevars", ()) or ())
        for instr in get_instructions_for(code, self.version):
            if instr.opname == "STORE_GLOBAL" and isinstance(
                instr.argval, str
            ):
                if instr.argval not in globals_:
                    globals_.append(instr.argval)
            elif instr.opname == "STORE_DEREF" and isinstance(
                instr.argval, str
            ):
                if (
                    instr.argval in freevars
                    and instr.argval not in nonlocals_
                ):
                    nonlocals_.append(instr.argval)
        declarations = []
        if globals_:
            declarations.append("global " + ", ".join(globals_))
        if nonlocals_:
            declarations.append("nonlocal " + ", ".join(nonlocals_))
        return declarations

    def _is_class_like(self, code: Any) -> bool:
        names = set(code.co_names)
        return "__module__" in names and "__qualname__" in names and code.co_name != "<module>"

    def _is_comp_like(self, code: Any) -> bool:
        return code.co_name in {"<genexpr>", "<listcomp>", "<setcomp>", "<dictcomp>"}

    def _direct_code_children(self, code: Any) -> List[Any]:
        seen: Set[int] = set()
        items: List[Any] = []
        for instr in get_instructions_for(code, self.version):
            if instr.opname == "LOAD_CONST" and _is_code_like(instr.argval):
                child = instr.argval
                key = id(child)
                if key not in seen:
                    seen.add(key)
                    items.append(child)
        if not items:
            for const in code.co_consts:
                if _is_code_like(const):
                    key = id(const)
                    if key not in seen:
                        seen.add(key)
                        items.append(const)
        return items

    def _function_header(
        self,
        code: Any,
        attributes: Optional[Dict[str, str]] = None,
    ) -> str:
        name = self._code_name(code)
        if self._is_comp_like(code):
            return f"def {name}(_iterable):"

        posonly = getattr(code, "co_posonlyargcount", 0)
        argcount = getattr(code, "co_argcount", 0)
        kwonly = getattr(code, "co_kwonlyargcount", 0)
        flags = getattr(code, "co_flags", 0)
        varnames = list(getattr(code, "co_varnames", ()))

        pos_params = [
            sanitize_param_name(n, i)
            for i, n in enumerate(varnames[:argcount])
        ]
        kw_params = [
            sanitize_param_name(n, argcount + i)
            for i, n in enumerate(
                varnames[argcount : argcount + kwonly]
            )
        ]
        rest = varnames[argcount + kwonly :]
        vararg_name = None
        kwarg_name = None
        if flags & 0x04 and rest:
            vararg_name = sanitize_identifier(rest[0], "args")
            rest = rest[1:]
        if flags & 0x08 and rest:
            kwarg_name = sanitize_identifier(rest[0], "kwargs")

        # Default values recorded from SET_FUNCTION_ATTRIBUTE in the
        # enclosing body: defaults tuple aligns to the last positional
        # parameters; kwdefaults is a {'name': value} map literal.
        attributes = attributes or {}
        defaults_expr = attributes.get("defaults")
        if defaults_expr:
            defaults = _split_top_level(defaults_expr)
            if defaults and len(defaults) <= len(pos_params):
                offset = len(pos_params) - len(defaults)
                for i, default in enumerate(defaults):
                    pos_params[offset + i] = (
                        f"{pos_params[offset + i]}={default}"
                    )
        kwdefaults_expr = attributes.get("kwdefaults")
        if kwdefaults_expr:
            kwdefaults: Dict[str, str] = {}
            for pair in _split_top_level(kwdefaults_expr):
                if ":" not in pair:
                    continue
                key, value = pair.split(":", 1)
                try:
                    key_name = ast.literal_eval(key.strip())
                except Exception:
                    continue
                kwdefaults[str(key_name)] = value.strip()
            kw_params = [
                f"{param}={kwdefaults[param]}"
                if param in kwdefaults else param
                for param in kw_params
            ]

        parts: List[str] = []
        if posonly:
            parts.extend(pos_params[:posonly])
            parts.append("/")
            parts.extend(pos_params[posonly:])
        else:
            parts.extend(pos_params)
        if vararg_name:
            parts.append(f"*{vararg_name}")
        elif kw_params:
            parts.append("*")
        parts.extend(kw_params)
        if kwarg_name:
            parts.append(f"**{kwarg_name}")

        prefix = "async def" if flags & 0x80 else "def"
        return f"{prefix} {name}({', '.join(p for p in parts if p)}):"

    def _body_lines(
        self, code: Any, kind: str
    ) -> Tuple[List[str], Dict[str, Dict[str, str]]]:
        builder = ExpressionBuilder(
            code, version=self.version, code_names=self._code_names
        )
        builder.reset()
        lines: List[str] = []
        items: List[tuple] = []
        # A statement is attributed to the first instruction that built
        # it, not the one that consumed it (a ``return`` statement ends
        # at RETURN_VALUE, which can sit exactly on the next block's
        # jump target and would then look empty).
        pending_offset = None

        instrs = list(get_instructions_for(code, self.version))

        def emit(index: int) -> int:
            """Consume one instruction (or one folded group); return the
            next index.  Every path advances, so a dropped statement can
            never spin the loop."""
            nonlocal pending_offset
            instr = instrs[index]
            if instr.opname in (
                    "PUSH_EXC_INFO", "POP_EXCEPT", "RERAISE",
                    "WITH_EXCEPT_START"):
                # Handler machinery never starts a statement; a stale
                # pending offset from the cleanup block before it
                # would misattribute the handler's first statement.
                pending_offset = None
            # Attribute a statement to its first real instruction, not
            # to a preceding RESUME/NOP: exception-region bounds start
            # exactly at that instruction, and the CFG structuring
            # pass matches statements to regions by offset.
            if pending_offset is None and instr.opname not in (
                    "RESUME", "RESUME_QUICK", "NOP", "NOT_TAKEN", "CACHE",
                    "EXTENDED_ARG", "PUSH_EXC_INFO", "POP_EXCEPT",
                    "RERAISE", "WITH_EXCEPT_START", "BEFORE_WITH",
                    "BEFORE_ASYNC_WITH", "SETUP_FINALLY", "SETUP_WITH",
                    "SETUP_CLEANUP", "POP_BLOCK", "COPY_FREE_VARS",
                    "MAKE_CELL", "RETURN_GENERATOR"):
                pending_offset = instr.offset
            if instr.opname == "GET_ITER":
                folded = _fold_comprehension(builder, instrs, index)
                if folded is not None:
                    next_index, expression = folded
                    builder.stack.push(expression, origin="COMP",
                                       is_temp=True)
                    return next_index
            if instr.opname == "COPY":
                next_index, folded = _named_expression(builder, instrs, index)
                if folded:
                    return next_index
            if instr.opname in _EXPR_JUMP_SENSE or instr.opname in (
                    "JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"):
                folded = _fold_conditional(builder, instrs, index)
                if folded is not None:
                    next_index, expression = folded
                    builder.stack.push(expression, origin="FOLD",
                                       is_temp=True)
                    return next_index
            if instr.opname in ("UNPACK_SEQUENCE", "UNPACK_EX"):
                # ``a, b = value`` compiles as UNPACK_SEQUENCE followed by
                # one store per target.  Reading them together keeps the
                # original names instead of inventing _u1_0 style
                # temporaries that are never defined in the output.
                count = int(instr.arg or 0)
                if instr.opname == "UNPACK_SEQUENCE":
                    span, star_at = count, None
                else:
                    before, after = count & 0xFF, count >> 8
                    span, star_at = before + after + 1, before
                names = []
                for step in range(1, span + 1):
                    if index + step >= len(instrs):
                        names = []
                        break
                    target = instrs[index + step]
                    if not target.opname.startswith("STORE_") \
                            or not isinstance(target.argval, str):
                        names = []
                        break
                    names.append(target.argval)
                if names and builder.stack:
                    value = builder.stack.pop().expr
                    parts = ["*" + name if pos == star_at else name
                             for pos, name in enumerate(names)]
                    items.append(("stmt", pending_offset,
                                  "%s = %s" % (", ".join(parts), value)))
                    pending_offset = None
                    return index + span + 1
            stmt = builder.process_instruction(instr)
            stmt_offset = pending_offset
            if stmt_offset is None:
                stmt_offset = instr.offset
            if instr.opname.startswith(_CONTROL_PREFIXES) or \
                    instr.opname == "POP_TOP" or \
                    instr.opname.startswith(("STORE_", "DELETE_")):
                # The next statement starts after this boundary, so a
                # dropped statement cannot lend its offset to the
                # statement that follows it.
                pending_offset = None
            if not stmt or not stmt.strip():
                return index + 1
            stmt = stmt.strip()

            marker = _parse_marker(stmt)
            if marker is not None:
                items.append(marker)
                pending_offset = None
                return index + 1

            if "<code object" in stmt or "__build_class__" in stmt:
                return index + 1
            if "<?>" in stmt:
                # Placeholder from an underflowed flattened stack
                # (exception-handler residue); never valid source.
                return index + 1
            if stmt == "return None" and kind in {"module", "class"}:
                return index + 1
            if kind == "class" and stmt.startswith("return"):
                # Synthetic class-cell return (__class__), not source.
                return index + 1
            if kind == "class":
                synthetic_prefixes = (
                    "__module__ =",
                    "__qualname__ =",
                    "__doc__ =",
                    "__firstlineno__ =",
                    "__static_attributes__ =",
                    # Python 3.14 class-body synthetic cells.
                    "__classdict__ =",
                    "__classdictcell__ =",
                    "__classcell__ =",
                    "__annotate_func__ =",
                )
                if stmt.startswith(synthetic_prefixes):
                    return index + 1
            if stmt.startswith("__import__("):
                return index + 1
            if kind in {"module", "class"} and stmt in {"__build_class__",
                                                        "None"}:
                return index + 1
            if stmt == "pass" and items and items[-1][0] == "stmt" \
                    and items[-1][2] == "pass":
                return index + 1

            items.append(("stmt", stmt_offset, stmt))
            pending_offset = None
            return index + 1

        index = 0
        while index < len(instrs):
            index = emit(index)

        # CFG context for the structuring pass: exception regions
        # from the CFG core, an expression-slice renderer, and the
        # if/for block builder as the fallback for everything else.
        ctx = None
        try:
            from .cfg import build_cfg
            cfg = build_cfg(code, self.version)
            regions = cfg.regions
        except Exception:
            regions = exception_regions(code)
        ctx = {
            "code": code,
            "version": self.version,
            "instrs": instrs,
            "regions": regions,
            "expr_from_slice": (
                lambda s, e: _sub_expression(builder, instrs, s, e)),
        }
        ctx["build_block"] = (
            lambda its, s, e, loop: _build_block(
                its, s, e, loop, ctx=ctx, hook=False))
        lines = _structure_items(items, kind, ctx=ctx)

        if kind == "module":
            lines = [line for line in lines if line != "return None"]
        # Adjacent ``a = b`` / ``b = a`` came from one tuple swap
        # whose values were both on the stack before either store.
        merged: List[str] = []
        i = 0
        while i < len(lines):
            if i + 1 < len(lines):
                first = re.fullmatch(
                    r"([A-Za-z_]\w*) = ([A-Za-z_]\w*)", lines[i]
                )
                second = re.fullmatch(
                    r"([A-Za-z_]\w*) = ([A-Za-z_]\w*)", lines[i + 1]
                )
                if (
                    first and second
                    and first.group(1) == second.group(2)
                    and first.group(2) == second.group(1)
                    and first.group(1) != first.group(2)
                ):
                    merged.append(
                        f"{first.group(1)}, {first.group(2)} = "
                        f"{first.group(2)}, {first.group(1)}"
                    )
                    i += 2
                    continue
            merged.append(lines[i])
            i += 1
        attributes = builder.function_attributes
        for class_name, bases in builder.class_bases.items():
            if bases:
                attributes.setdefault(class_name, {})["bases"] = (
                    ", ".join(bases)
                )
        return merged, attributes

    def _emit_line(self, line: str) -> None:
        self.output_lines.append(("    " * self.indent + line) if line else "")



# ---------------------------------------------------------------------------
# Post-processing and repair
# ---------------------------------------------------------------------------


BROKEN_CALL_CLEAR_PATTERN = re.compile(
    r"""
    (?P<callee>['\"](?:cls|clear)['\"])\s*
    \(\s*
    (?P<arg>['\"](?:cls|clear)['\"])\s*
    \)
    """,
    re.VERBOSE,
)

BROKEN_AUGASSIGN_PATTERN = re.compile(
    r"""
    (?P<lhs>[A-Za-z_][\w\.]*)
    \s*=\s*
    \(\s*
    (?P=lhs)
    \s*(?P<op>\+=|-=|\*=|/=|//=|%=|&=|\|=|\^=|<<=|>>=)
    \s*(?P<rhs>[^()\n]+?)
    \s*\)
    """,
    re.VERBOSE,
)

BROKEN_NONE_CALL_PATTERN = re.compile(r"\bNone\s*\(\s*None\s*,\s*None\s*\)")
BROKEN_STR_CALL_PATTERN = re.compile(r"(?<![\w.])(['\"])(?P<name>[A-Za-z_][A-Za-z0-9_]*)\1\((['\"])(?P=name)\3\)")
BROKEN_RETURN_NONE_PATTERN = re.compile(r"^\s*return\s+None\s*$", re.M)


def _strip_redundant_parens(text: str) -> str:
    text = re.sub(r"\breturn\s+\(([^()\n]+)\)", r"return \1", text)
    text = re.sub(r"\bdel\s+\(([^()\n]+)\)", r"del \1", text)
    return text


def _simplify_join_calls(text: str) -> str:
    text = re.sub(r'""\.join\(\[([^\[\]]+)\]\)', r'"".join([\1])', text)
    return text


def _drop_noise_lines(lines: List[str]) -> List[str]:
    cleaned: List[str] = []
    for line in lines:
        s = line.strip()
        if not s:
            cleaned.append(line)
            continue
        if s in {"None(None, None)", "__build_class__"}:
            continue
        if s.startswith("ImportError") or s.startswith("ModuleNotFoundError"):
            continue
        if re.fullmatch(r"[A-Za-z_][\w.]*\(None, None\)", s):
            continue
        cleaned.append(line)
    return cleaned


def restore_common_decompiler_artifacts(source: str) -> str:
    """Heuristically repair common bytecode-to-source artifacts."""
    if not source:
        return source

    source = source.replace(" + NULL|self", "")
    source = source.replace("NULL|self", "")
    source = source.replace("NULL + ", "")
    source = source.replace("NULL+", "")

    def _clear_call_repl(match: re.Match) -> str:
        arg = match.group("arg")
        return f"os.system({arg})"

    source = BROKEN_CALL_CLEAR_PATTERN.sub(_clear_call_repl, source)
    source = BROKEN_AUGASSIGN_PATTERN.sub(lambda m: f"{m.group('lhs')} {m.group('op')} {m.group('rhs').strip()}", source)
    source = BROKEN_STR_CALL_PATTERN.sub(lambda m: f"{m.group('name')}('{m.group('name')}')", source)
    source = re.sub(r"\s*\+\s*NULL\|self\b", "", source)
    source = _strip_redundant_parens(source)
    source = _simplify_join_calls(source)

    lines: List[str] = []
    prev_blank = False
    for line in source.splitlines():
        s = line.strip()
        if s in {"None(None, None)"}:
            continue
        if not s:
            if prev_blank:
                continue
            prev_blank = True
        else:
            prev_blank = False
        lines.append(line)

    lines = _drop_noise_lines(lines)
    return "\n".join(lines) + ("\n" if lines else "")


def strip_comments_and_docstrings(source: str) -> str:
    try:
        sio = io.StringIO(source)
        out: List[str] = []
        prev_toktype = tokenize.INDENT
        last_lineno = -1
        last_col = 0

        for tok in tokenize.generate_tokens(sio.readline):
            tok_type = tok.type
            tok_string = tok.string
            start_line, start_col = tok.start
            end_line, end_col = tok.end

            if start_line > last_lineno:
                last_col = 0

            if start_col > last_col:
                out.append(" " * (start_col - last_col))

            if tok_type == tokenize.COMMENT:
                pass
            elif tok_type == tokenize.STRING:
                if prev_toktype in (tokenize.INDENT, tokenize.NEWLINE, tokenize.NL):
                    pass
                else:
                    out.append(tok_string)
            else:
                out.append(tok_string)

            prev_toktype = tok_type
            last_lineno = end_line
            last_col = end_col

        text = "".join(out)
    except Exception:
        return source

    try:
        tree = ast.parse(text)

        class DocstringRemover(ast.NodeTransformer):
            def _strip_first(self, node: ast.AST) -> ast.AST:
                body = getattr(node, "body", None)
                if isinstance(body, list) and body:
                    first = body[0]
                    if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant):
                        if isinstance(first.value.value, str):
                            body.pop(0)
                return node

            def visit_Module(self, node: ast.Module) -> ast.AST:
                self.generic_visit(node)
                return self._strip_first(node)

            def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
                self.generic_visit(node)
                return self._strip_first(node)

            def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
                self.generic_visit(node)
                return self._strip_first(node)

            def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
                self.generic_visit(node)
                return self._strip_first(node)

        tree = DocstringRemover().visit(tree)
        ast.fix_missing_locations(tree)
        if hasattr(ast, "unparse"):
            cleaned = ast.unparse(tree)
            return cleaned + ("\n" if not cleaned.endswith("\n") else "")
        return text
    except Exception:
        return text


def _post_ast_cleanup(text: str) -> str:
    try:
        tree = ast.parse(text)
    except Exception:
        return text

    class Cleanup(ast.NodeTransformer):
        def visit_Expr(self, node: ast.Expr) -> Any:
            self.generic_visit(node)
            if isinstance(node.value, ast.Constant) and node.value.value is None:
                return None
            return node

        def visit_Pass(self, node: ast.Pass) -> Any:
            return node

    tree = Cleanup().visit(tree)
    ast.fix_missing_locations(tree)
    try:
        if hasattr(ast, "unparse"):
            cleaned = ast.unparse(tree)
            return cleaned + ("\n" if not cleaned.endswith("\n") else "")
    except Exception:
        pass
    return text


def format_with_autopep8(source: str, passes: int = 1) -> str:
    source = restore_common_decompiler_artifacts(source)
    source = strip_comments_and_docstrings(source)
    source = _post_ast_cleanup(source)
    if autopep8 is None:
        return source

    options = {
        "aggressive": 2,
        "experimental": True,
        "max_line_length": 88,
    }

    for _ in range(max(1, passes)):
        try:
            source = autopep8.fix_code(source, options=options)
        except Exception:
            break
    return source


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------


def collect_paths(inputs: Sequence[str], recurse: bool = False, ext: str = ".pyc") -> List[Path]:
    result: List[Path] = []
    for item in inputs:
        p = Path(item)
        if p.is_dir():
            if recurse:
                result.extend(sorted(p.rglob(f"*{ext}")))
            else:
                result.extend(sorted(p.glob(f"*{ext}")))
        else:
            if ext == "" or p.suffix == ext or p.name.endswith(ext):
                result.append(p)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pyc-rebuilder", description="Best-effort .pyc / marshal / source extractor.")
    parser.add_argument("files", nargs="*", default=["."], help=".pyc files, .py files, or directories")
    parser.add_argument("-o", "--output", help="Write output to file")
    parser.add_argument("-r", "--recurse", action="store_true", help="Recurse into directories")
    parser.add_argument("--show-dis", action="store_true", help="Append disassembly to output")
    parser.add_argument("--strict", action="store_true", help="Abort on the first error")
    parser.add_argument("--no-format", action="store_true", help="Skip auto-formatting")
    parser.add_argument("--selftest", action="store_true", help="Run a tiny local syntax self-test and exit")
    return parser


class PycDecompiler:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.header: Optional[PycHeader] = None
        self.code: Optional[Any] = None
        self._load()

    def _load(self) -> None:
        suffix = self.path.suffix.lower()
        
        if suffix == ".pyc":
            self.header, self.code = read_pyc_file(self.path)
        elif suffix == ".py":
            text = self.path.read_text(encoding="utf-8", errors="ignore")
            self.code = extract_marshaled_code_object(text)
            if self.code is None:
                raise RuntimeError(f"Could not extract a code object from {self.path}")
        else:
            raise RuntimeError(f"Unsupported file type: {self.path}")

    def decompile(self, show_disassembly: bool = False, format_source: bool = True) -> str:
        if self.code is None:
            raise RuntimeError("No code object loaded")

        version = self.header.version if self.header else None
        decompiler = StructuredDecompiler(self.code, version=version)
        try:
            source = decompiler.decompile()
        except Exception as exc:
            label = (
                f"Python {version[0]}.{version[1]}"
                if version else "unknown-version"
            )
            raise RuntimeError(
                f"decompile_failed_{label}_bytecode: "
                f"{format_exception(exc)}"
            ) from exc
        if format_source:
            source = format_with_autopep8(source)

        parts = [
            f"# Source: {self.path}",
            f"# Python version: {_version_banner()}",
            "# BY: AHMEDALHRRANI ~ T.me : @maho_s9",
            "",
            source.rstrip(),
        ]

        if show_disassembly:
            parts.extend(["", "# --- Disassembly ---", self._disassemble()])

        return "\n".join(parts).rstrip() + "\n"

    def _disassemble(self) -> str:
        buf = io.StringIO()
        version = self.header.version if self.header else None
        try:
            if isinstance(self.code, CodeLike):
                for child in _walk_code_objects(self.code):
                    buf.write(f"# {child.co_qualname or child.co_name}\n")
                    for instr in decode_instructions(
                        child, version or (3, 14)
                    ):
                        buf.write(
                            f"{instr.offset:6} {instr.opname} "
                            f"{instr.argrepr}\n"
                        )
            else:
                try:
                    dis.dis(self.code, file=buf, **get_dis_kwargs())
                except TypeError:
                    dis.dis(self.code, file=buf)
        except Exception as exc:
            buf.write(f"# Disassembly failed: {format_exception(exc)}")
        return buf.getvalue().rstrip()

    def __str__(self) -> str:
        return self.decompile(show_disassembly=False, format_source=True)



def decompile_python_source(path: Path, show_disassembly: bool = False, format_source: bool = True) -> str:
    text = path.read_text(encoding="utf-8", errors="ignore")
    code = extract_marshaled_code_object(text)
    if code is None:
        raise RuntimeError(f"Could not extract a code object from {path}")

    decompiler = StructuredDecompiler(code)
    source = decompiler.decompile()
    if format_source:
        source = format_with_autopep8(source)

    parts = [
        f"# Source: {path}",
        f"# Python version: {_version_banner()}",
        "# BY: AHMEDALHRRANI ~ T.me : @maho_s9",
        "",
        source.rstrip(),
    ]

    if show_disassembly:
        buf = io.StringIO()
        try:
            dis.dis(code, file=buf, **get_dis_kwargs())
        except TypeError:
            dis.dis(code, file=buf)
        parts.extend(["", "# --- Disassembly ---", buf.getvalue().rstrip()])

    return "\n".join(parts).rstrip() + "\n"


def process_path(path: Path, show_disassembly: bool, format_source: bool) -> str:
    return PycDecompiler(path).decompile(show_disassembly=show_disassembly, format_source=format_source)


# ---------------------------------------------------------------------------
# Tiny self-test
# ---------------------------------------------------------------------------


REGRESSION_SNIPPETS: Tuple[str, ...] = (
    "email.split('@')[0]",
    "response.json()['date']",
    "hit += 1",
    "os.system('clear')",
    "requests.post(url, headers=headers, data=data)",
    "''.join([a, b, c])",
)


def selftest_compile_roundtrip(snippets: Iterable[str]) -> List[Tuple[str, bool]]:
    results: List[Tuple[str, bool]] = []
    for s in snippets:
        try:
            compile(s, "<selftest>", "exec")
            results.append((s, True))
        except Exception:
            results.append((s, False))
    return results


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.selftest:
        results = selftest_compile_roundtrip(REGRESSION_SNIPPETS)
        for snippet, ok in results:
            print(f"{snippet!r}: {'OK' if ok else 'FAIL'}")
        return 0

    paths: List[Path] = []
    for item in args.files:
        p = Path(item)
        if p.is_dir():
            paths.extend(collect_paths([item], recurse=args.recurse, ext=".pyc"))
            paths.extend(collect_paths([item], recurse=args.recurse, ext=".py"))
        else:
            if p.exists():
                paths.append(p)

    if not paths:
        print("No input files found.", file=sys.stderr)
        return 1

    outputs: List[str] = []
    for path in paths:
        try:
            outputs.append(process_path(path, show_disassembly=args.show_dis, format_source=not args.no_format))
        except Exception as exc:
            outputs.append(f"# Error processing {path}: {format_exception(exc)}\n")
            if args.strict:
                raise

    final = "\n".join(outputs).rstrip() + "\n"

    if args.output:
        try:
            Path(args.output).write_text(final, encoding="utf-8")
        except Exception as exc:
            print(f"Failed to write output: {exc}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(final)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
