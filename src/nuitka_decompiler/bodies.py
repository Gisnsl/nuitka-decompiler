"""Function-body recovery by symbolic lifting of native code.

Consumes the attribution shape produced by the attribution stage::

    {"modules": {module: {
        "mod_consts_addr": int, "function_table_addr": int,
        "functions": [{"qualname", "name", "kind", "code_index",
                       "impl_addr", "impl_offset", "impl_size",
                       "confidence", "evidence"}]}}}

plus ``constants_sections`` (list of ``{"name", "count", "constants"}``
dicts, or a dict with a ``"sections"`` list) and ``native_info``
(``functions``/``sections``/``plt``/``symbols``).

Method, in short: decode each attributed ``impl_*`` function to the
architecture-neutral IR of :mod:`body_ir` (x86-64 via
:mod:`x86decode`, aarch64/arm32/x86-32 via their backends, which
rename argument/frame registers to the executor's virtual names and
prove absolute addresses for constants/GOT/C strings), split it into
basic blocks, and symbolically execute each block with registers /
stack slots holding Python expressions.  The executor, helper
classification and printer are shared by every architecture; only
the decode backend and the :class:`body_ir.ArchProfile` differ, so
the x86-64 path and its measured numbers are unchanged.
Constants come from ``mod_consts + index*8`` loads, arguments from
``python_pars`` loads, locals from the on-stack locals struct.
CPython PLT calls map directly to operations; internal helpers are
classified by *behaviour* (which PLT calls they wrap, which module
constant they load) with a stated confidence, never by guessing a
name.  NULL-check / refcount / type-check branches are recognised as
error-propagation plumbing and pruned with evidence; real conditional
branches become block terminators handed to
``structure.structure_blocks`` when that module is present.  Anything
not understood is a named unknown and flips ``recovered`` to False --
nothing is invented.

Module bodies (``qualname == "<module>"``) are treated as top-level
statements: imports, global assignments and the
``if __name__ == '__main__':`` guard are recovered; function/class
creation events become structural comments (the definitions themselves
belong to the reconstruction stage, not duplicated here), and
unrecovered module-level pieces are named in ``unknowns`` with a
``module-level:`` prefix.

Everything is bounded: function size, instruction count, block count,
helper-scan size/depth and wall time per function.
"""

from __future__ import annotations

import ast
import bisect
import re
import struct
import time

from .body_ir import canonical_body_arch, profile_for_arch
from .x86decode import REG64, decode

__all__ = ["recover_bodies"]

_MAX_IMPL_SIZE = 0x20000
_MAX_INSNS = 20000
_MAX_BLOCKS = 2000
_MAX_HELPER_SCAN = 0x2000
_MAX_BODIES = 512
_TIME_BUDGET_S = 2.0

_ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
_CALLEE_SAVED = {"rbx", "rbp", "r12", "r13", "r14", "r15"}
_CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}

# ------------------------------------------------------------ expressions
# An expression is a tuple whose first item is a tag:
#   ("name", str) ("const", value) ("code", qualname) ("attr", obj, str)
#   ("item", obj, key) ("call", func, [args], {kw: value})
#   ("binop", op, l, r) ("cmp", op, l, r) ("unary", op, x)
#   ("tuple", [..]) ("list", [..]) ("dict", [(k, v)]) ("set", [..])
#   ("int", n) ("cstr", str) ("tstate",) ("pars",) ("moddict",)
#   ("module",) ("import", name, fromlist_tuple) ("unknown", desc)
#   ("addr", int)  -- address of a global / lea result
#   ("builder", kind, [slots]) -- tuple/list under construction

_BINOP_PREC = {"or": 3, "and": 4, "|": 6, "^": 7, "&": 8, "<<": 9,
               ">>": 9, "+": 10, "-": 10, "*": 11, "@": 11, "/": 11,
               "//": 11, "%": 11, "**": 12}


def _unwrap_pending(expr):
    while isinstance(expr, tuple) and expr and expr[0] == "pending":
        expr = expr[2]
    return expr


def _render_fstring(expr):
    """Render ''.join(parts) as an f-string when every part is proven.

    Parts must be string constants, ``format(value, spec)`` results or
    ``str``/``repr`` calls; anything else returns None so the plain
    join call is rendered instead (nothing invented).
    """
    func = _unwrap_pending(expr[1])
    if func[0] != "attr" or func[2] != "join" or len(expr[2]) != 1:
        return None
    sep = _const_str(_unwrap_pending(func[1]))
    if sep != "":
        return None
    parts_expr = _unwrap_pending(expr[2][0])
    if parts_expr[0] == "builder":
        slots = parts_expr[2]
        if any(s is None for s in slots):
            return None
        parts = slots
    elif parts_expr[0] in ("tuple", "list"):
        parts = parts_expr[1]
    else:
        return None
    if not parts:
        return None
    out = []
    has_field = False
    for part in parts:
        part = _unwrap_pending(part)
        text = _const_str(part)
        if text is not None:
            out.append(text.replace("\\", "\\\\").replace('"', '\\"')
                       .replace("{", "{{").replace("}", "}}")
                       .replace("\n", "\\n").replace("\r", "\\r")
                       .replace("\t", "\\t"))
            continue
        if part[0] == "format":
            spec = _const_str(_unwrap_pending(part[2]))
            if spec is None or any(c in spec for c in "{}\"'\\"):
                return None
            field = _render(part[1])
            if spec:
                field += ":" + spec
            out.append("{" + field + "}")
            has_field = True
            continue
        if part[0] == "call" and len(part[2]) in (1, 2):
            callee = _unwrap_pending(part[1])
            if callee == ("name", "format"):
                spec = ""
                if len(part[2]) == 2:
                    spec = _const_str(_unwrap_pending(part[2][1]))
                    if spec is None or any(
                            c in spec for c in "{}\"'\\"):
                        return None
                field = _render(part[2][0])
                if spec:
                    field += ":" + spec
                out.append("{" + field + "}")
                has_field = True
                continue
            if len(part[2]) != 1:
                return None
            if callee == ("name", "str"):
                out.append("{" + _render(part[2][0]) + "}")
                has_field = True
                continue
            if callee == ("name", "repr"):
                out.append("{" + _render(part[2][0]) + "!r}")
                has_field = True
                continue
        return None
    if not has_field:
        return None
    return 'f"' + "".join(out) + '"'


_render_depth = [0]


def _render(expr, prec: int = 0) -> str:
    # Builder slots can reference themselves through a store; cap
    # the recursion instead of crashing the lift.
    if _render_depth[0] > 60:
        return "__nuitka_unknown__('deeply nested expression')"
    _render_depth[0] += 1
    try:
        return _render_inner(expr, prec)
    finally:
        _render_depth[0] -= 1


def _render_inner(expr, prec: int = 0) -> str:
    if expr is None:
        return "None"
    tag = expr[0]
    if tag == "name":
        return expr[1]
    if tag == "const":
        return _render_const(expr[1])
    if tag == "code":
        return f"__nuitka_unknown__('code object {expr[1]}')"
    if tag == "attr":
        base = _render(expr[1], 16)
        if expr[1][0] == "int":
            base = f"({base})"
        return f"{base}.{expr[2]}"
    if tag == "item":
        return f"{_render(expr[1], 16)}[{_render(expr[2])}]"
    if tag == "call":
        # ''.join((const, format(x, spec), const)) is an f-string.
        fstring = _render_fstring(expr)
        if fstring is not None:
            return fstring
        args = [_render(a) for a in expr[2]]
        args += [f"{k}={_render(v)}" for k, v in expr[3].items()]
        return f"{_render(expr[1], 16)}({', '.join(args)})"
    if tag in ("binop", "cmp"):
        op = expr[1]
        p = _BINOP_PREC.get(op, 5)
        text = f"{_render(expr[2], p)} {op} {_render(expr[3], p + 1)}"
        return f"({text})" if p < prec else text
    if tag == "unary":
        op = expr[1]
        if op in ("not",):
            text = f"not {_render(expr[2], 5)}"
            return f"({text})" if prec > 5 else text
        return f"{op}{_render(expr[2], 13)}"
    if tag == "tuple":
        items = expr[1]
        if not items:
            return "()"
        inner = ", ".join(_render(i) for i in items)
        return f"({inner},)" if len(items) == 1 else f"({inner})"
    if tag == "list":
        return "[" + ", ".join(_render(i) for i in expr[1]) + "]"
    if tag == "set":
        if not expr[1]:
            return "set()"
        return "{" + ", ".join(_render(i) for i in expr[1]) + "}"
    if tag == "dict":
        return "{" + ", ".join(f"{_render(k)}: {_render(v)}"
                                for k, v in expr[1]) + "}"
    if tag == "int":
        return str(expr[1])
    if tag == "cstr":
        return repr(expr[1])
    if tag == "import":
        return f"__import__({expr[1]!r})"
    if tag == "builder":
        slots = [s if s is not None else ("unknown", "unfilled slot")
                 for s in expr[2]]
        return _render((expr[1], slots))
    if tag == "pending":
        return _render(expr[2], prec)
    if tag == "truthy":
        return f"bool({_render(expr[1])})"
    if tag == "ifexp":
        text = (f"{_render(expr[2], 2)} if {_render(expr[1])} "
                f"else {_render(expr[3], 2)}")
        return f"({text})" if prec > 1 else text
    if tag == "abs":
        return f"abs({_render(expr[1])})"
    if tag == "contains":
        return f"{_render(expr[2], 5)} in {_render(expr[1], 5)}"
    if tag == "memload":
        return f"__nuitka_unknown__('memory load')"
    if tag == "gindex":
        return f"__nuitka_unknown__('global cache index')"
    if tag == "status":
        # C status result (bool/int) of a statement-level operation;
        # as a Python value the operation evaluates to None.
        return "None"
    if tag == "machine":
        return f"__nuitka_unknown__({expr[1]!r})"
    if tag == "global":
        return expr[1]
    if tag == "format":
        spec = _const_str(expr[2])
        if spec == "":
            return f"format({_render(expr[1])})"
        return f"format({_render(expr[1])}, {_render(expr[2])})"
    if tag == "slotref":
        return _render(expr[2], prec)
    if tag == "cell":
        return expr[1]
    if tag == "function":
        return "__nuitka_unknown__('function object')"
    if tag == "unknown":
        return f"__nuitka_unknown__({expr[1]!r})"
    if tag in ("tstate", "pars", "moddict", "module"):
        return f"__nuitka_unknown__({tag!r})"
    if tag == "addr":
        return f"__nuitka_unknown__('global at {expr[1]:#x}')"
    return "__nuitka_unknown__('bad expression')"


def _render_const(value) -> str:
    # CodeRecord-like objects are handled by the caller as ("code", ...);
    # anything else literal renders via repr, bounded.
    try:
        text = repr(value)
    except Exception:
        return "__nuitka_unknown__('unrepr-able constant')"
    if len(text) > 500:
        return "__nuitka_unknown__('oversized constant')"
    return text


def _is_python_expr(expr) -> bool:
    return expr is not None and expr[0] in (
        "name", "const", "attr", "item", "call", "binop", "cmp",
        "unary", "tuple", "list", "dict", "set", "import", "builder",
        "pending", "truthy", "ifexp", "abs", "contains", "format",
        "global", "cell")


def _expr_has_unknown(expr, _seen=None) -> bool:
    if not isinstance(expr, tuple) or not expr:
        return False
    if _seen is None:
        _seen = set()
    if id(expr) in _seen:
        return False
    _seen.add(id(expr))
    if expr[0] in ("unknown", "machine", "gindex"):
        return True
    for part in expr[1:]:
        if isinstance(part, tuple) and _expr_has_unknown(part, _seen):
            return True
        if isinstance(part, list) and any(
                _expr_has_unknown(p, _seen)
                for p in part if isinstance(p, tuple)):
            return True
        if isinstance(part, dict) and any(
                _expr_has_unknown(v, _seen) for v in part.values()):
            return True
    return False


def _const_str(expr):
    """String value of a const/cstr expression, else None."""
    if expr is None:
        return None
    if expr[0] == "const" and isinstance(expr[1], str):
        return expr[1]
    if expr[0] == "cstr":
        return expr[1]
    return None


_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


# ------------------------------------------------------- helper classifier

_PLT_BINOP = {
    "PyNumber_Add": "+", "PyNumber_Subtract": "-", "PyNumber_Multiply": "*",
    "PyNumber_TrueDivide": "/", "PyNumber_FloorDivide": "//",
    "PyNumber_Remainder": "%", "PyNumber_Power": "**",
    "PyNumber_Lshift": "<<", "PyNumber_Rshift": ">>",
    "PyNumber_And": "&", "PyNumber_Or": "|", "PyNumber_Xor": "^",
    "PyNumber_MatrixMultiply": "@",
}
_PLT_INPLACE = {
    "PyNumber_InPlaceAdd": "+=", "PyNumber_InPlaceSubtract": "-=",
    "PyNumber_InPlaceMultiply": "*=", "PyNumber_InPlaceTrueDivide": "/=",
    "PyNumber_InPlaceFloorDivide": "//=", "PyNumber_InPlaceRemainder": "%=",
    "PyNumber_InPlacePower": "**=", "PyNumber_InPlaceLshift": "<<=",
    "PyNumber_InPlaceRshift": ">>=", "PyNumber_InPlaceAnd": "&=",
    "PyNumber_InPlaceOr": "|=", "PyNumber_InPlaceXor": "^=",
    "PyNumber_InPlaceMatrixMultiply": "@=",
}
_PLT_UNARY = {"PyNumber_Negative": "-", "PyNumber_Positive": "+",
              "PyNumber_Invert": "~", "PyObject_Not": "not"}
_PLT_KIND = {
    "PyObject_RichCompare": "richcompare",
    "PyObject_RichCompareBool": "richcompare",
    "PyObject_GetAttr": "getattr", "PyObject_GetAttrString": "getattr_cstr",
    "PyObject_SetAttr": "setattr", "PyObject_SetAttrString": "setattr_cstr",
    "PyObject_DelAttr": "delattr",
    "PyObject_GetItem": "getitem", "PySequence_GetItem": "getitem",
    "PyDict_GetItem": "getitem", "PyDict_GetItemWithError": "getitem",
    "PyObject_SetItem": "setitem", "PySequence_SetItem": "setitem",
    "PyDict_SetItem": "dict_setitem", "PyDict_SetItemString": "dict_setitem_cstr",
    "PyObject_DelItem": "delitem", "PyDict_DelItem": "delitem",
    "PyList_Append": "list_append", "PySet_Add": "set_add",
    "PyObject_GetIter": "getiter", "PyIter_Next": "iter_next",
    "PyObject_Call": "call_obj", "PyObject_CallFunctionObjArgs": "call_objargs",
    "PyObject_CallMethodObjArgs": "call_method_objargs",
    "PyObject_CallFunction": "call_format",
    "_PyObject_MakeTpCall": "call_obj", "PyVectorcall_Function": "call_obj",
    "PyImport_ImportModule": "import_cstr",
    "PyImport_ImportModuleLevelObject": "import_level",
    "PyImport_Import": "import_obj",
    "PyObject_Length": "len", "PyObject_Size": "len",
    "PySequence_Length": "len", "PyMapping_Length": "len",
    "PyObject_Str": "str", "PyObject_Repr": "repr",
    "PyUnicode_Format": "format_op", "PyUnicode_Join": "join",
    "PyList_New": "list_new", "PyTuple_New": "tuple_new",
    "PyDict_New": "dict_new", "PySet_New": "set_new",
    "PyFrozenSet_New": "frozenset_new",
    "PyObject_IsInstance": "isinstance", "PyObject_IsSubclass": "issubclass",
    "PyObject_HasAttr": "hasattr", "PyObject_HasAttrString": "hasattr_cstr",
    "PyErr_SetObject": "raise", "PyErr_SetString": "raise_cstr",
    "PyLong_FromLong": "int_from", "PyLong_FromSsize_t": "int_from",
    "PyFloat_FromDouble": "float_from",
    "PyFunction_New": "make_function",
    "PyObject_Type": "type_of",
    "PySequence_List": "list_of", "PySequence_Tuple": "tuple_of",
    "PyDict_Copy": "dict_copy", "PyList_GetItem": "getitem",
    "PyTuple_GetItem": "getitem", "PyObject_IsTrue": "truthy",
    "PyObject_Hash": "hash", "PySequence_Contains": "contains",
    "PySequence_Index": "index_of", "PySequence_Count": "count_of",
    "PyList_SetItem": "setitem", "PyTuple_SetItem": "setitem",
    "PyFile_WriteObject": "print", "PyFile_WriteString": "print",
    "PyNumber_Long": "int_of", "PyNumber_Float": "float_of",
    "PyObject_Unicode": "str", "PyUnicode_FromObject": "str",
}
# PLT calls that are plumbing, not semantics.
_PLT_NOISE = {
    "_Py_Dealloc", "abort", "__stack_chk_fail", "_PyThreadState_GetCurrent",
    "PyErr_Print", "PyErr_PrintEx", "_PyErr_NormalizeException",
    "PyErr_Clear", "PyErr_Occurred", "PyErr_Fetch", "PyErr_Restore",
    "PyErr_NoMemory", "strlen", "strcmp", "strncmp", "memcpy", "memset",
    "memcmp", "free", "PyMem_Free", "PyObject_Free", "PyMem_Malloc",
    "PyObject_Malloc", "PyMem_Calloc", "PyMem_Realloc", "PyObject_Realloc",
    "_PyObject_GC_New", "PyObject_GC_New", "_PyObject_New", "PyObject_GC_Del",
    "_Py_NewReference", "Py_IncRef", "Py_DecRef", "PyErr_Format",
    "PyErr_SetNone", "PyErr_BadArgument", "_PyErr_ChainStackItem",
    "PyUnicode_FromString", "PyUnicode_FromStringAndSize",
    "PyUnicode_DecodeUTF8", "PyUnicode_InternInPlace",
    "PyUnicode_AsUTF8", "PyUnicode_GetLength", "PyLong_AsLong",
    "PyLong_AsLongAndOverflow", "PyFloat_AsDouble", "PyErr_WriteUnraisable",
    "_PyErr_WriteUnraisableMsg", "Py_MakePendingCalls",
    "PyThread_get_thread_ident", "PyEval_SaveThread", "PyEval_AcquireThread",
    "__snprintf_chk", "__printf_chk", "__fprintf_chk", "fflush",
    "PyObject_ClearWeakRefs", "_PyWeakref_ClearRef", "PyObject_IS_GC",
    "_PyType_Lookup", "PyType_IsSubtype", "PyUnicode_Compare",
    "PySys_GetObject", "PySys_SetObject", "PyType_Ready",
    "__memcpy_chk", "__memset_chk", "__strcpy_chk", "dladdr", "strdup",
    "dirname", "basename", "PyUnicode_FromFormat", "PyOS_snprintf",
    "PyObject_GC_New", "PyObject_GC_Track", "PyObject_GC_UnTrack",
    "PyModule_GetDict", "PyModule_GetName", "PyModule_GetFilenameObject",
    "PyImport_GetModuleDict", "PyCapsule_New", "PyStructSequence_New",
    "PyStructSequence_InitType", "PyEval_GetFuncName",
}
_CMP_OPS = ["<", "<=", "==", "!=", ">", ">="]  # Py_LT..Py_GE


def _function_extent(insns, blob: bytes, profile=None) -> int:
    """Instruction count up to the real end of a function.

    Native function sizes often merge following functions, so bound by
    the first ``ret``/tail-jump that is followed by padding or an
    ``endbr64`` and is not jumped over from inside the function.
    Non-x86 backends emit the same ``ret``/``jmp`` vocabulary; their
    padding is zero words / literal pools, so a return followed by
    an undecodable word or the blob end is the extent there.
    """
    if not insns:
        return 0
    jumps = []
    for ins in insns:
        if ins.mnemonic.startswith("j"):
            for op in ins.operands:
                if op["kind"] == "imm":
                    jumps.append((ins.addr, op["value"],
                                  ins.mnemonic))
    arch = profile.arch if profile is not None else "x86_64"
    for i, ins in enumerate(insns):
        if ins.mnemonic == "ret" or (
                ins.mnemonic == "jmp" and ins.operands
                and ins.operands[0]["kind"] in ("reg", "mem")):
            end = ins.addr + ins.size
            nxt = end - insns[0].addr
            tail = blob[nxt:nxt + 16]
            if arch == "x86_64":
                if not (not tail or tail[:1] in (b"\xcc", b"\x90")
                        or tail.startswith(b"\xf3\x0f\x1e\xfa")
                        or tail[:2] in (b"\x66\x90", b"\x0f\x1f")):
                    continue
            elif tail and tail[:4] not in (b"\x00\x00\x00\x00",) \
                    and not (i + 1 < len(insns)
                             and insns[i + 1].unknown):
                continue
            # A real end is not jumped over from inside: every
            # conditional jump before it lands at or before it.
            # (Unconditional jumps out are tail calls.)
            if any(src < end and target > end
                   for src, target, mn in jumps if mn != "jmp"):
                continue
            return i + 1
    return len(insns)


# CPython 3.12 type-object slot offsets (stable ABI layout used by
# compiled code for inlined operations).  Used only when the load
# pattern is unambiguous: [obj+8] is the type pointer.
_TP_SLOTS = {
    64: ("getattr", None), 72: ("setattr", None),
    88: ("repr", None), 120: ("hash", None),
    128: ("call_slot", None), 136: ("str", None),
    144: ("getattr", None), 152: ("setattr", None),
    200: ("richcompare", None), 216: ("getiter", None),
    224: ("iter_next", None), 272: ("getattr", None),
    280: ("setattr", None),
}
_NB_SLOTS = {
    0: ("binop", "+"), 8: ("binop", "-"), 16: ("binop", "*"),
    24: ("binop", "%"), 40: ("binop", "**"), 48: ("unary", "-"),
    56: ("unary", "+"), 64: ("abs", None), 72: ("truthy", None),
    80: ("unary", "~"), 88: ("binop", "<<"), 96: ("binop", ">>"),
    104: ("binop", "&"), 112: ("binop", "^"), 120: ("binop", "|"),
    152: ("inplace", "+="), 160: ("inplace", "-="),
    168: ("inplace", "*="), 176: ("inplace", "%="),
    184: ("inplace", "**="), 192: ("inplace", "<<="),
    200: ("inplace", ">>="), 208: ("inplace", "&="),
    216: ("inplace", "^="), 224: ("inplace", "|="),
    232: ("binop", "//"), 240: ("binop", "/"),
    248: ("inplace", "//="), 256: ("inplace", "/="),
    272: ("binop", "@"), 280: ("inplace", "@="),
}
_BUILTIN_TYPE_NAMES = {
    "int", "float", "bool", "str", "bytes", "bytearray", "list",
    "tuple", "dict", "set", "frozenset", "type", "range", "complex",
    "slice", "object",
}
# PySequenceMethods keeps the was_sq_slice/was_sq_ass_slice holes:
# length, concat, repeat, item, hole, ass_item, hole, contains,
# inplace_concat, inplace_repeat.
_SQ_SLOTS = {0: ("len", None), 8: ("binop", "+"), 16: ("binop", "*"),
             24: ("getitem", None), 40: ("setitem", None),
             56: ("contains", None), 64: ("inplace", "+="),
             72: ("inplace", "*=")}
_MP_SLOTS = {0: ("len", None), 8: ("getitem", None),
             16: ("setitem", None)}


def _slot_kind(expr):
    """Classify an indirect-call target expression as a type slot.

    Recognises memload chains: [ [obj+8] + tp_offset ] and
    [ [ [obj+8] + 96/104/112 ] + sub_offset ] (number/sequence/mapping
    method tables).  Returns (kind, op) or None.
    """
    if not isinstance(expr, tuple) or expr[0] != "memload":
        return None
    base, disp = expr[1], expr[2]

    def is_type_expr(e):
        # [obj+8] type pointer, a GOT-loaded type object, or a builtin
        # type name proven by a GOT relocation (int/str/...).
        if not isinstance(e, tuple) or not e:
            return False
        if e[0] == "memload" and e[2] == 8:
            return True
        if e[0] == "memload" and isinstance(e[1], tuple) \
                and e[1][0] == "addr":
            return True
        return e[0] == "name" and e[1] in _BUILTIN_TYPE_NAMES

    if is_type_expr(base):
        return _TP_SLOTS.get(disp)
    if isinstance(base, tuple) and base[0] == "memload":
        inner_base, inner_disp = base[1], base[2]
        # Method-table pointer load: [type+96/104/112] is the
        # nb/sq/mp table even when the type load itself was lost
        # (register overwritten between the two loads); an indirect
        # call through [table+slot] is that slot's operation.
        table = {96: _NB_SLOTS, 104: _SQ_SLOTS,
                 112: _MP_SLOTS}.get(inner_disp)
        if table is not None:
            return table.get(disp)
        if is_type_expr(inner_base):
            return _TP_SLOTS.get(disp)
        # [ [obj+8] + tp_offset ] with the inner load's base lost:
        # the outer offset is still a type slot offset, and this
        # expression is only consulted for indirect call targets.
        if inner_disp == 8:
            return _TP_SLOTS.get(disp)
    return None


# GOT-slot symbol -> Python expression, for the CPython singletons and
# builtin types/exceptions whose identity is proven by the relocation
# naming the slot (never guessed from the address alone).
_GOT_EXPRS = {
    "_Py_NoneStruct": ("const", None),
    "_Py_TrueStruct": ("const", True),
    "_Py_FalseStruct": ("const", False),
    "_Py_EllipsisObject": ("const", Ellipsis),
    "_Py_NotImplementedStruct": ("name", "NotImplemented"),
    "PyLong_Type": ("name", "int"), "PyFloat_Type": ("name", "float"),
    "PyBool_Type": ("name", "bool"), "PyUnicode_Type": ("name", "str"),
    "PyBytes_Type": ("name", "bytes"),
    "PyByteArray_Type": ("name", "bytearray"),
    "PyList_Type": ("name", "list"), "PyTuple_Type": ("name", "tuple"),
    "PyDict_Type": ("name", "dict"), "PySet_Type": ("name", "set"),
    "PyFrozenSet_Type": ("name", "frozenset"),
    "PyType_Type": ("name", "type"), "PyRange_Type": ("name", "range"),
    "PyComplex_Type": ("name", "complex"),
    "PySlice_Type": ("name", "slice"),
}


def _got_symbol_expr(name: str):
    if name in _GOT_EXPRS:
        return _GOT_EXPRS[name]
    if name.startswith("PyExc_") and _IDENT_RE.match(name[6:]):
        return ("name", name[6:])
    return None


def _parse_got_symbols(data: bytes) -> dict:
    """Map GOT slot address -> symbol name from ELF relocations.

    ELF64 (RELA) and ELF32 (REL/RELA, arm32/x86-32) forms.
    Bounded and defensive: any malformed structure yields {}.
    """
    out = {}
    try:
        if len(data) < 52 or data[:4] != b"\x7fELF" or data[5] != 1:
            return out
        if data[4] == 1:
            return _parse_got_symbols32(data)
        if data[4] != 2:
            return out
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        shentsize = struct.unpack_from("<H", data, 0x3A)[0]
        shnum = struct.unpack_from("<H", data, 0x3C)[0]
        if not shoff or shentsize < 64 or not 0 < shnum <= 256:
            return out
        sections = []
        for i in range(shnum):
            off = shoff + i * shentsize
            if off + 64 > len(data):
                return {}
            _name, shtype, _flags, _addr, offset, size, link, _info, \
                _align, entsize = struct.unpack_from("<IIQQQQIIQQ",
                                                     data, off)
            sections.append((shtype, offset, size, link, entsize))
        for shtype, offset, size, link, entsize in sections:
            if shtype != 4 or entsize < 24 or link >= len(sections):
                continue  # SHT_RELA only
            sym_type, sym_off, sym_size, sym_link, sym_entsize = \
                sections[link]
            if sym_type != 11 or sym_entsize < 24 \
                    or sym_link >= len(sections):
                continue  # SHT_DYNSYM
            _t, str_off, str_size, _l, _e = sections[sym_link]
            count = min(size // entsize, 200000)
            for i in range(count):
                roff = offset + i * entsize
                if roff + 24 > len(data):
                    break
                r_offset, r_info, _addend = struct.unpack_from(
                    "<QQq", data, roff)
                sym_idx = r_info >> 32
                soff = sym_off + sym_idx * sym_entsize
                if soff + 24 > len(data) or sym_idx * sym_entsize \
                        >= sym_size:
                    continue
                name_off = struct.unpack_from("<I", data, soff)[0]
                if name_off >= str_size:
                    continue
                start = str_off + name_off
                end = data.find(b"\x00", start,
                                min(start + 256, str_off + str_size,
                                    len(data)))
                if end <= start:
                    continue
                try:
                    name = data[start:end].decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if name and r_offset:
                    out[r_offset] = name
    except Exception:
        return {}
    return out


def _parse_got_symbols32(data: bytes) -> dict:
    """ELF32 form of :func:`_parse_got_symbols` (REL and RELA)."""
    out = {}
    try:
        shoff = struct.unpack_from("<I", data, 0x20)[0]
        shentsize = struct.unpack_from("<H", data, 0x2E)[0]
        shnum = struct.unpack_from("<H", data, 0x30)[0]
        if not shoff or shentsize < 40 or not 0 < shnum <= 256:
            return out
        sections = []
        for i in range(shnum):
            off = shoff + i * shentsize
            if off + 40 > len(data):
                return {}
            _name, shtype, _flags, _addr, offset, size, link, _info, \
                _align, entsize = struct.unpack_from("<IIIIIIIIII",
                                                     data, off)
            sections.append((shtype, offset, size, link, entsize))
        for shtype, offset, size, link, entsize in sections:
            if shtype not in (4, 9) or link >= len(sections):
                continue  # SHT_RELA / SHT_REL
            rel_entsize = 12 if shtype == 4 else 8
            if entsize < rel_entsize:
                continue
            sym_type, sym_off, sym_size, sym_link, sym_entsize = \
                sections[link]
            if sym_type != 11 or sym_entsize < 16 \
                    or sym_link >= len(sections):
                continue  # SHT_DYNSYM
            _t, str_off, str_size, _l, _e = sections[sym_link]
            count = min(size // entsize, 200000)
            for i in range(count):
                roff = offset + i * entsize
                if roff + rel_entsize > len(data):
                    break
                r_offset, r_info = struct.unpack_from("<II", data, roff)
                sym_idx = r_info >> 8
                soff = sym_off + sym_idx * sym_entsize
                if soff + 16 > len(data) or sym_idx * sym_entsize \
                        >= sym_size:
                    continue
                name_off = struct.unpack_from("<I", data, soff)[0]
                if name_off >= str_size:
                    continue
                start = str_off + name_off
                end = data.find(b"\x00", start,
                                min(start + 256, str_off + str_size,
                                    len(data)))
                if end <= start:
                    continue
                try:
                    name = data[start:end].decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if name and r_offset:
                    out[r_offset] = name
    except Exception:
        return {}
    return out


class _Binary:
    """Address translation + PLT + function starts over the image."""

    def __init__(self, data: bytes, native_info: dict, profile=None):
        self.data = data
        self.profile = profile or profile_for_arch("x86_64")
        self.got_symbols = _parse_got_symbols(data)
        # IAT/GOT names from the native stage (PE/Mach-O have no ELF
        # relocations to parse); ELF entries already present win.
        for addr, name in (native_info.get("iat") or {}).items():
            try:
                self.got_symbols.setdefault(int(addr), str(name))
            except (TypeError, ValueError):
                continue
        self.sections = [s for s in (native_info.get("sections") or [])
                         if isinstance(s, dict)]
        self.plt = {}
        for addr, name in (native_info.get("plt") or {}).items():
            try:
                self.plt[int(addr)] = str(name)
                if self.profile.arch == "arm32":
                    # Thumb-bit tolerance for call targets.
                    self.plt.setdefault(int(addr) & ~1, str(name))
                    self.plt.setdefault(int(addr) | 1, str(name))
            except (TypeError, ValueError):
                continue
        starts = []
        for f in native_info.get("functions") or []:
            if isinstance(f, dict) and isinstance(f.get("address"), int):
                starts.append(f["address"])
                if self.profile.arch == "arm32":
                    starts.append(f["address"] & ~1)
        self.func_starts = sorted(set(starts))
        # Defined function symbols by name: a PLT stub whose name is
        # an internal helper (default-visibility build) classifies
        # by the helper body it forwards to, not as an import.
        self.symbol_addrs = {}
        for s in native_info.get("symbols") or []:
            if isinstance(s, dict) and s.get("kind") == "function" \
                    and isinstance(s.get("address"), int) \
                    and s["address"]:
                self.symbol_addrs.setdefault(str(s.get("name")),
                                             s["address"])
        self._classify_cache = {}
        self._scan_cache = {}
        # (base, constants list) pairs, filled by recover_bodies so the
        # classifier can recognise module-variable accessors.
        self.mod_consts = []

    def addr_to_offset(self, addr: int):
        for s in self.sections:
            base = s.get("address") or 0
            size = s.get("size") or 0
            off = s.get("offset") or 0
            # Address 0 is a legitimate section/segment start
            # (ELF without section headers); only size excludes.
            if size and base <= addr < base + size:
                delta = addr - base
                if off + delta < len(self.data):
                    return off + delta
        if 0 <= addr < len(self.data):
            return addr
        return None

    def read_cstr(self, addr: int, limit: int = 256):
        off = self.addr_to_offset(addr)
        if off is None:
            return None
        end = self.data.find(b"\x00", off, off + limit)
        if end < 0:
            return None
        try:
            text = self.data[off:end].decode("utf-8")
        except UnicodeDecodeError:
            return None
        if text and all(c.isprintable() or c in "\t\n" for c in text):
            return text
        return None

    def const_at(self, addr: int):
        """(index, value) if addr is a mod_consts slot, else None."""
        stride = self.profile.ptr_size
        for base, consts in self.mod_consts:
            if base and base <= addr < base + stride * len(consts) \
                    and (addr - base) % stride == 0:
                idx = (addr - base) // stride
                return idx, consts[idx]
        return None

    def decode_at(self, blob: bytes, addr: int, max_insns: int):
        """Decode with this binary's architecture backend."""
        profile = self.profile
        if profile.arch == "arm32":
            profile = profile.with_thumb(bool(addr & 1))
            addr &= ~1
        return profile.decode(blob, addr, max_insns=max_insns)

    def scan_function(self, addr: int, max_size: int = _MAX_HELPER_SCAN):
        """Decode a helper body (bounded by next known function start)."""
        key = (addr, max_size)
        if key in self._scan_cache:
            return self._scan_cache[key]
        off = self.addr_to_offset(addr & ~1
                                  if self.profile.arch == "arm32"
                                  else addr)
        if off is None:
            return []
        end = addr + max_size
        i = bisect.bisect_right(self.func_starts, addr)
        if i < len(self.func_starts) and self.func_starts[i] > addr:
            end = min(end, self.func_starts[i])
        blob = self.data[off:off + (end - addr)]
        insns = self.decode_at(blob, addr, max_insns=4000)
        result = insns[:_function_extent(insns, blob, self.profile)]
        if len(self._scan_cache) < 8192:
            self._scan_cache[key] = result
        return result

    # Kinds whose C result is a status code, not a Python object.
    _STATUS_KINDS = {"setattr", "setattr_cstr", "setitem",
                     "dict_setitem", "dict_setitem_cstr", "delattr",
                     "delitem", "list_append", "set_add"}

    def classify(self, addr: int, depth: int = 0) -> dict:
        """Classify an internal helper by observed behaviour.

        Returns {"kind", "op", "confidence", "evidence", "name"} where
        kind is a semantic tag or "unknown"/"noise".  ``returns`` is
        "status_bool" (helper: nonzero = success), "status_int"
        (direct CPython API: 0 = success, -1 = error) or "object".
        """
        if addr in self.plt:
            result = self._classify_plt(self.plt[addr])
            if result["kind"] == "unknown":
                # Default-visibility build: the PLT stub forwards to
                # a defined internal helper of the same name.
                real = self.symbol_addrs.get(self.plt[addr])
                if real and real != addr and depth <= 4:
                    inner = self.classify(real, depth + 1)
                    if inner["kind"] != "unknown":
                        inner = dict(inner)
                        inner["evidence"] = (
                            f"PLT stub {addr:#x} forwards to "
                            f"{self.plt[addr]}: " + inner["evidence"])
                        return inner
            return result
        if depth > 4:
            return {"kind": "unknown", "op": None,
                    "confidence": "low",
                    "evidence": f"helper {addr:#x} classification "
                                f"recursion guard"}
        # Cache per (addr, depth): classification at a shallower
        # depth may legitimately see deeper callees, so a depth-
        # limited result must never answer a shallower query.
        if (addr, depth) in self._classify_cache:
            return dict(self._classify_cache[(addr, depth)])
        result = self._classify_inner(addr, depth)
        if result["kind"] in self._STATUS_KINDS \
                or result["kind"] == "inplace":
            # Compiled-code helpers wrap the CPython status into a
            # bool (false = error); the operation itself is a
            # statement, so this must not become a Python value.
            result.setdefault("returns", "status_bool")
        if len(self._classify_cache) < 8192:
            self._classify_cache[(addr, depth)] = dict(result)
        return result

    def _classify_plt(self, name: str) -> dict:
        if name in _PLT_BINOP:
            return {"kind": "binop", "op": _PLT_BINOP[name],
                    "confidence": "high", "evidence": f"PLT {name}"}
        if name in _PLT_INPLACE:
            return {"kind": "inplace", "op": _PLT_INPLACE[name],
                    "confidence": "high", "evidence": f"PLT {name}"}
        if name in _PLT_UNARY:
            return {"kind": "unary", "op": _PLT_UNARY[name],
                    "confidence": "high", "evidence": f"PLT {name}"}
        if name in _PLT_KIND:
            kind = _PLT_KIND[name]
            result = {"kind": kind, "op": None,
                      "confidence": "high", "evidence": f"PLT {name}"}
            if kind in self._STATUS_KINDS or kind == "print":
                # Direct CPython API: 0 = success, -1 = error.
                result["returns"] = "status_int"
            if name == "PyObject_RichCompareBool":
                result["returns"] = "enum"
            return result
        if name in _PLT_NOISE:
            return {"kind": "noise", "op": None, "confidence": "high",
                    "evidence": f"PLT plumbing {name}"}
        return {"kind": "unknown", "op": None, "confidence": "low",
                "evidence": f"unmapped PLT {name}"}

    def _classify_inner(self, addr: int, depth: int) -> dict:
        insns = self.scan_function(addr)
        if not insns:
            return {"kind": "unknown", "op": None, "confidence": "low",
                    "evidence": f"helper {addr:#x} not decodable"}
        plt_calls = []
        internal_calls = []
        insn_addrs = {ins.addr for ins in insns}
        const_loads = []      # (index, value) mod_consts loads
        cstr_leas = []
        richcompare_op = None
        last_edx_imm = None
        arg_regs = list(self.profile.arg_regs)
        caller_saved = self.profile.caller_saved
        cmp_op_reg = arg_regs[2] if len(arg_regs) > 2 else None
        origin = {reg: i for i, reg in enumerate(arg_regs)}
        stack_imms = {}   # cdecl: [esp+disp] -> immediate stored
        push_imms = []    # cdecl: pushed immediates/origins
        for ins in insns:
            if ins.mnemonic == "mov" and len(ins.operands) == 2 \
                    and ins.operands[0]["kind"] == "reg" \
                    and ins.operands[1]["kind"] == "reg":
                src = _canon_reg(ins.operands[1]["name"])
                dst = _canon_reg(ins.operands[0]["name"])
                if src in origin:
                    origin[dst] = origin[src]
                else:
                    origin.pop(dst, None)
            elif ins.mnemonic in ("mov", "movzx", "movsx", "lea",
                                  "pop") and ins.operands \
                    and ins.operands[0]["kind"] == "reg":
                origin.pop(_canon_reg(ins.operands[0]["name"]), None)
            if cmp_op_reg and ins.mnemonic == "mov" \
                    and len(ins.operands) == 2 \
                    and ins.operands[0]["kind"] == "reg" \
                    and _canon_reg(ins.operands[0]["name"]) == cmp_op_reg \
                    and ins.operands[1]["kind"] == "imm":
                last_edx_imm = ins.operands[1]["value"]
            if cmp_op_reg and ins.mnemonic == "xor" \
                    and len(ins.operands) == 2 \
                    and _canon_reg(ins.operands[0].get("name") or "") \
                    == cmp_op_reg \
                    and _canon_reg(ins.operands[1].get("name") or "") \
                    == cmp_op_reg:
                last_edx_imm = 0
            if not arg_regs:
                # cdecl stack arguments: track immediates stored to
                # argument slots and pushed values, so the
                # rich-compare operator (arg2) is still proven.
                if ins.mnemonic == "mov" and len(ins.operands) == 2 \
                        and ins.operands[0]["kind"] == "mem" \
                        and ins.operands[0].get("base") in ("esp", "rsp") \
                        and ins.operands[1]["kind"] == "imm":
                    stack_imms[ins.operands[0].get("disp", 0)] = \
                        ins.operands[1]["value"]
                if ins.mnemonic == "push" and ins.operands:
                    if ins.operands[0]["kind"] == "imm":
                        push_imms.append(ins.operands[0]["value"])
                    else:
                        push_imms.append(None)
            if ins.mnemonic in ("call", "jmp") and ins.operands \
                    and ins.operands[0]["kind"] == "imm":
                target = ins.operands[0]["value"]
                if target in self.plt:
                    plt_calls.append(self.plt[target])
                    if self.plt[target] == "PyObject_RichCompare" \
                            and last_edx_imm is None and not arg_regs:
                        # cdecl: operator is arg2 at [esp+16] virtual
                        # (third slot), or the third pushed value.
                        cand = stack_imms.get(16)
                        if cand is None and len(push_imms) >= 3:
                            cand = push_imms[-3]
                        if cand is not None and 0 <= cand < len(_CMP_OPS):
                            last_edx_imm = cand
                    if self.plt[target] == "PyObject_RichCompare" \
                            and last_edx_imm is not None \
                            and 0 <= last_edx_imm < len(_CMP_OPS):
                        # Reflected dispatch swaps the operands and
                        # mirrors the operator; normalise to the
                        # helper's own argument order (arg1, arg2
                        # after tstate, or arg0, arg1).
                        op = _CMP_OPS[last_edx_imm]
                        left_arg = origin.get(arg_regs[0]) \
                            if arg_regs else None
                        right_arg = origin.get(arg_regs[1]) \
                            if len(arg_regs) > 1 else None
                        if left_arg is not None \
                                and right_arg is not None \
                                and left_arg > right_arg:
                            op = {"<": ">", "<=": ">=", ">": "<",
                                  ">=": "<=", "==": "==",
                                  "!=": "!="}[op]
                        richcompare_op = op
                elif target != addr and (ins.mnemonic == "call"
                                         or target not in insn_addrs):
                    # A tail jump out of the helper is a delegation
                    # call for classification purposes.
                    internal_calls.append(target)
            for op in ins.operands:
                if op["kind"] == "mem" and op.get("rip_target") is not None:
                    hit = self.const_at(op["rip_target"])
                    if hit is not None:
                        const_loads.append(hit)
                    elif ins.mnemonic == "lea":
                        text = self.read_cstr(op["rip_target"])
                        if text is not None:
                            cstr_leas.append(text)
            if ins.mnemonic == "call":
                for reg in list(origin):
                    if reg in caller_saved:
                        del origin[reg]
                stack_imms.clear()
                push_imms.clear()
        # Inlined type-slot dispatch inside the helper (e.g. attribute
        # lookup via tp_getattro, truthiness via nb_bool).
        slot_kinds = []
        has_indirect = False
        type_regs = set()    # regs holding a type pointer ([obj+8])
        table_regs = {}      # reg -> "nb"/"sq"/"mp" method table
        slot_origin = {reg: i for i, reg in enumerate(arg_regs)}
        slot_rsp_delta = 0
        for ins in insns:
            if ins.mnemonic == "push":
                slot_rsp_delta += 8
            elif ins.mnemonic == "pop":
                slot_rsp_delta -= 8
            elif ins.mnemonic in ("sub", "add") \
                    and len(ins.operands) == 2 \
                    and _canon_reg(ins.operands[0].get("name")
                                   or "") == "rsp" \
                    and ins.operands[1]["kind"] == "imm":
                slot_rsp_delta += ins.operands[1]["value"] \
                    if ins.mnemonic == "sub" \
                    else -ins.operands[1]["value"]
            if ins.mnemonic in ("call", "jmp") and ins.operands \
                    and ins.operands[0]["kind"] in ("reg", "mem"):
                has_indirect = True
            if ins.mnemonic == "call":
                # Caller-saved type/table pointers do not survive.
                type_regs -= caller_saved
                for reg in list(table_regs):
                    if reg in caller_saved:
                        del table_regs[reg]
                for reg in list(slot_origin):
                    if reg in caller_saved:
                        del slot_origin[reg]
                continue
            if ins.mnemonic == "mov" and len(ins.operands) == 2 \
                    and ins.operands[0]["kind"] == "reg" \
                    and ins.operands[1]["kind"] == "mem" \
                    and ins.operands[1].get("base") \
                    and not ins.operands[1].get("index"):
                dst = _canon_reg(ins.operands[0]["name"])
                base = _canon_reg(ins.operands[1]["base"])
                disp = ins.operands[1].get("disp", 0)
                if not arg_regs and base == "rsp":
                    # cdecl: [esp+4] is arg0 (virtual slot key 8).
                    key = disp - slot_rsp_delta
                    if key in (8, 16, 24, 32, 40):
                        slot_origin[dst] = key // 8 - 1
                    else:
                        slot_origin.pop(dst, None)
                    type_regs.discard(dst)
                    table_regs.pop(dst, None)
                elif disp == 8 and (self.profile.arch == "x86_64"
                                    or base in slot_origin):
                    # [obj+8] is the type pointer only when the base
                    # is a proven argument object; other +8 loads
                    # (dict keys, frames) are not type pointers.
                    type_regs.add(dst)
                    table_regs.pop(dst, None)
                    slot_origin.pop(dst, None)
                elif base in type_regs and disp in _TP_SLOTS:
                    slot_kinds.append(_TP_SLOTS[disp])
                    type_regs.discard(dst)
                    table_regs.pop(dst, None)
                elif base in type_regs and disp in (96, 104, 112):
                    table_regs[dst] = {96: "nb", 104: "sq",
                                       112: "mp"}[disp]
                    type_regs.discard(dst)
                elif base in table_regs:
                    table = {"nb": _NB_SLOTS, "sq": _SQ_SLOTS,
                             "mp": _MP_SLOTS}[table_regs[base]]
                    if disp in table:
                        slot_kinds.append(table[disp])
                    type_regs.discard(dst)
                    table_regs.pop(dst, None)
                else:
                    type_regs.discard(dst)
                    table_regs.pop(dst, None)
            elif ins.mnemonic == "mov" and len(ins.operands) == 2 \
                    and ins.operands[0]["kind"] == "reg" \
                    and ins.operands[1]["kind"] == "reg":
                src = _canon_reg(ins.operands[1]["name"])
                dst = _canon_reg(ins.operands[0]["name"])
                if src in type_regs:
                    type_regs.add(dst)
                else:
                    type_regs.discard(dst)
                if src in table_regs:
                    table_regs[dst] = table_regs[src]
                else:
                    table_regs.pop(dst, None)
                if src in slot_origin:
                    slot_origin[dst] = slot_origin[src]
                else:
                    slot_origin.pop(dst, None)
            elif self.profile.arch != "x86_64" \
                    and ins.operands and ins.operands[0]["kind"] == "reg" \
                    and ins.mnemonic in (
                        "mov", "movzx", "movsx", "movsxd", "lea",
                        "add", "sub", "xor", "and", "or", "imul",
                        "shl", "shr", "sar", "pop", "inc", "dec",
                        "neg", "not", "other"):
                # Any other write to a register ends its argument /
                # type-pointer provenance (e.g. a GOT load into an
                # argument register is not the argument any more).
                # x86-64 keeps the original linear tracking: its
                # helpers overwrite the type register on the long
                # fast path and still dispatch through it on the
                # merged slow path.
                dst = _canon_reg(ins.operands[0]["name"])
                slot_origin.pop(dst, None)
                type_regs.discard(dst)
                table_regs.pop(dst, None)
        # --- structural fingerprints --------------------------------
        # Argument provenance: which argument register a value came
        # from, and (arg, disp, mode, src_arg) memory accesses on it.
        arg_of = {reg: i for i, reg in enumerate(arg_regs)}
        derived = {}
        accesses = []
        acc_rsp_delta = 0
        got_refs = set()
        tp_flags_test = False
        used_args = set()
        for ins in insns:
            ops = ins.operands
            if ins.mnemonic == "push":
                acc_rsp_delta += 8
            elif ins.mnemonic == "pop":
                acc_rsp_delta -= 8
            elif ins.mnemonic in ("sub", "add") and len(ops) == 2 \
                    and _canon_reg(ops[0].get("name") or "") == "rsp" \
                    and ops[1]["kind"] == "imm":
                acc_rsp_delta += ops[1]["value"] \
                    if ins.mnemonic == "sub" else -ops[1]["value"]
            stack_arg_load = False
            if not arg_regs and ins.mnemonic == "mov" \
                    and len(ops) == 2 and ops[0]["kind"] == "reg" \
                    and ops[1]["kind"] == "mem" \
                    and _canon_reg(ops[1].get("base") or "") == "rsp" \
                    and not ops[1].get("index"):
                key = ops[1].get("disp", 0) - acc_rsp_delta
                if key in (8, 16, 24, 32, 40):
                    arg_of[_canon_reg(ops[0]["name"])] = key // 8 - 1
                    used_args.add(key // 8 - 1)
                    stack_arg_load = True
            for j, op in enumerate(ops):
                if op["kind"] == "reg" and not (
                        j == 0 and ins.mnemonic in (
                            "mov", "movzx", "movsx", "lea", "pop")):
                    idx = arg_of.get(_canon_reg(op["name"]))
                    if idx is not None:
                        used_args.add(idx)
                if op["kind"] == "mem":
                    for reg in (op.get("base"), op.get("index")):
                        if reg:
                            idx = arg_of.get(_canon_reg(reg))
                            if idx is not None:
                                used_args.add(idx)
            for op in ops:
                if op["kind"] == "mem" and op.get("rip_target") is not None:
                    symbol = self.got_symbols.get(op["rip_target"])
                    if symbol:
                        got_refs.add(symbol)
            if ins.mnemonic == "test" and len(ops) == 2 \
                    and ops[1]["kind"] == "imm" \
                    and ops[1]["value"] & 0x80000000:
                tp_flags_test = True
            if ins.mnemonic == "call":
                for reg in list(arg_of):
                    if reg in caller_saved:
                        del arg_of[reg]
                for reg in list(derived):
                    if reg in caller_saved:
                        del derived[reg]
                continue
            if len(ops) != 2:
                continue
            dst, src = ops
            if ins.mnemonic == "mov" and dst["kind"] == "reg" \
                    and src["kind"] == "reg":
                s, d = _canon_reg(src["name"]), _canon_reg(dst["name"])
                if s in arg_of:
                    arg_of[d] = arg_of[s]
                elif d in arg_of and d in caller_saved:
                    del arg_of[d]
                if s in derived:
                    derived[d] = derived[s]
                continue
            for op, mode in ((src, "load"), (dst, "store")):
                if ins.mnemonic in ("cmp", "test"):
                    mode = "load"
                if op["kind"] != "mem" or not op.get("base") \
                        or op.get("index"):
                    continue
                base = _canon_reg(op["base"])
                if base in arg_of:
                    src_arg = None
                    if mode == "store" and src["kind"] == "reg":
                        src_arg = arg_of.get(_canon_reg(src["name"]))
                    accesses.append((arg_of[base], op.get("disp", 0),
                                     mode, src_arg,
                                     op.get("size", 64)))
                    if mode == "load" and dst["kind"] == "reg" \
                            and ins.mnemonic in ("mov", "movzx",
                                                 "movsx", "movsxd"):
                        derived[_canon_reg(dst["name"])] = arg_of[base]
            if ins.mnemonic == "lea" and dst["kind"] == "reg" \
                    and src["kind"] == "mem" and src.get("base"):
                base = _canon_reg(src["base"])
                if base in arg_of:
                    accesses.append((arg_of[base], src.get("disp", 0),
                                     "lea", None, 64))
                    derived[_canon_reg(dst["name"])] = arg_of[base]
            # A register overwritten by a load/lea/ALU result no
            # longer holds its argument value.
            if dst["kind"] == "reg" and not stack_arg_load \
                    and ins.mnemonic in (
                    "mov", "movzx", "movsx", "movsxd", "lea", "add",
                    "sub", "xor", "and", "or", "imul", "shl", "shr",
                    "sar", "pop", "movq", "movd", "inc", "dec"):
                arg_of.pop(_canon_reg(dst["name"]), None)

        def has_access(arg, disp, mode=None, src_arg=None):
            return any(a == arg and d == disp
                       and (mode is None or m == mode)
                       and (src_arg is None or s == src_arg)
                       for a, d, m, s, _sz in accesses)

        name_consts_fp = [v for _i, v in const_loads
                          if isinstance(v, str)]
        # Call-result check: (tstate, callable, result) -> result.
        # The result argument is moved into the return register
        # first, the thread state's exception-state field (+96)
        # is read to validate result/error consistency, and the
        # only PLT calls are dealloc / PyErr_Format on the error
        # path.  Classifying this as noise would replace the
        # checked value with a plumbing placeholder downstream,
        # so it is a pass-through of the result operand (index 1
        # once tstate is stripped by the caller).
        first_real = next(
            (ins for ins in insns
             if ins.mnemonic not in ("endbr64", "nop")), None)
        if first_real is not None \
                and first_real.mnemonic == "mov" \
                and len(first_real.operands) == 2 \
                and _canon_reg(first_real.operands[0].get("name")
                               or "") == self.profile.ret_reg \
                and len(arg_regs) > 2 \
                and _canon_reg(first_real.operands[1].get("name")
                               or "") == arg_regs[2] \
                and has_access(0, 96, "load") \
                and set(plt_calls) <= {"_Py_Dealloc", "PyErr_Format"} \
                and "PyErr_Format" in plt_calls \
                and not slot_kinds and not has_indirect \
                and len(insns) <= 90:
            return {"kind": "passthrough", "op": 1,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} checks a call "
                                 f"result (rax=arg2, exception-state "
                                 f"read, dealloc/PyErr_Format only) "
                                 f"and returns it")}
        # Out-of-line list append: PyListObject fields size +16,
        # ob_item +24, allocated +32 on arg0, growth failure via
        # PyErr_NoMemory, no internal calls.
        if has_access(0, 16) and has_access(0, 24) \
                and has_access(0, 32) and not internal_calls \
                and set(plt_calls) <= {"PyErr_NoMemory",
                                       "_Py_Dealloc"} \
                and len(insns) <= 90:
            return {"kind": "list_append", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} appends to a "
                                 f"list (size/ob_item/allocated "
                                 f"fields)")}
        # Frame-locals attach: stores the type-description pointer
        # into the frame ([frame+88] = arg2), reads [frame+112],
        # and calls nothing semantic.  Pure plumbing.
        if not plt_calls and not internal_calls \
                and has_access(0, 88, "store", src_arg=1) \
                and has_access(0, 112, "load"):
            return {"kind": "noise", "op": None, "confidence": "medium",
                    "evidence": (f"helper {addr:#x} attaches frame "
                                 f"locals (type-description store, "
                                 f"no calls)")}
        # Frame creation / code-object use: the code object's flags
        # byte at +48 is tested, the module dict is read at +16/+24,
        # and only dealloc/no-memory PLT calls appear.  Pure plumbing.
        plt_names = set(plt_calls)
        if plt_names <= {"_Py_Dealloc", "PyErr_NoMemory"} \
                and internal_calls and len(insns) <= 90:
            if has_access(1, 48, "load"):
                return {"kind": "noise", "op": None,
                        "confidence": "medium",
                        "evidence": (f"helper {addr:#x} creates a "
                                     f"frame (code flags + module "
                                     f"dict)")}
            if has_access(0, 48, "load") or has_access(1, 112, "load"):
                return {"kind": "noise", "op": None,
                        "confidence": "medium",
                        "evidence": (f"helper {addr:#x} marks a code "
                                     f"object used (flags byte)")}
        # CPython dict-keys lookup: dk_log2_index_bytes/dk_log2_capacity
        # bytes at +8/+9 and the indices array at +32.
        if has_access(0, 8, "load") and has_access(0, 9, "load") \
                and has_access(0, 32, "lea"):
            return {"kind": "noise", "op": None, "confidence": "medium",
                    "evidence": (f"helper {addr:#x} is a dict-keys "
                                 f"index lookup (machine result)")}
        # String-dict operations: the name's cached hash lives at
        # [name+24]; the dict's keys at [dict+32].  Require the
        # dict-keys lookup subcall as corroborating evidence, so a
        # plain [arg+24] field access is not enough.
        def has_dict_keys_call():
            if depth >= 2:
                return False
            return any("dict-keys" in self.classify(t, depth + 1)
                       .get("evidence", "") for t in internal_calls)

        if has_access(1, 24, "load") and internal_calls \
                and not has_access(0, 24, "load") \
                and has_dict_keys_call():
            return {"kind": "global_read_name", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} looks up a module "
                                 f"variable by name argument "
                                 f"(unicode hash + dict lookup)")}
        if has_access(2, 24, "load") \
                and (has_access(1, 32, "load")
                     or has_access(1, 24, "load")) \
                and has_dict_keys_call():
            if any(s == 3 for _a, _d, m, s, _sz in accesses
                   if m == "store"):
                return {"kind": "dict_set_name", "op": None,
                        "confidence": "medium",
                        "evidence": (f"helper {addr:#x} stores into a "
                                     f"string dict by name argument "
                                     f"(unicode hash + value store)"),
                        "returns": "status_bool"}
            return {"kind": "dict_get_name", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} reads a string "
                                 f"dict by name argument "
                                 f"(unicode hash + dict lookup)")}
        # Iterator / format helpers identified by their error text or
        # the __format__ name constant they load.
        if any("not iterable" in text for text in cstr_leas) \
                or any(isinstance(v, str) and "not iterable" in v
                       for _i, v in const_loads):
            return {"kind": "getiter", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} raises 'not "
                                 f"iterable' (iterator creation)")}
        if "__format__" in name_consts_fp:
            return {"kind": "format_value", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} loads '__format__' "
                                 f"(builtin format)")}
        if "PyRange_Type" in got_refs:
            arity = max([a for a in used_args if a >= 1],
                        default=1)
            return {"kind": "range_call", "op": arity,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} constructs a "
                                 f"range (PyRange_Type, "
                                 f"{arity} arg(s))")}
        if "PyLong_Type" in got_refs \
                and set(plt_calls) <= {"_Py_NewReference"} \
                and not internal_calls and 60 <= len(insns) <= 130 \
                and any(ins.mnemonic == "shr" and len(ins.operands) == 2
                        and ins.operands[1].get("value") == 30
                        for ins in insns):
            return {"kind": "long_digit_add", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} adds digit "
                                 f"arrays (PyLong_Type, "
                                 f"_Py_NewReference)")}
        if any("isinstance()" in text for text in cstr_leas):
            return {"kind": "isinstance_call", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} raises "
                                 f"isinstance() errors (builtin "
                                 f"isinstance)")}
        # Print helper: loads the 'print' name and calls it through
        # the vectorcall protocol; a plain print accessor is much
        # smaller and makes no indirect call.
        if name_consts_fp == ["print"] and has_indirect \
                and len(insns) >= 60:
            return {"kind": "print", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} looks up 'print' "
                                 f"and calls it (builtin print)")}
        # Single/two-arg print: loads 'print' and delegates to a
        # call helper with it as the callable.
        if name_consts_fp == ["print"] and depth < 2 \
                and len(insns) < 80:
            for target in internal_calls:
                sub = self.classify(target, depth + 1)
                if sub["kind"] in ("call_generic", "call_obj",
                                   "call_objargs"):
                    # Arity from which value arguments the helper
                    # actually reads (arg1, or arg1+arg2).
                    arity = 2 if 2 in used_args else 1
                    return {"kind": "print", "op": arity,
                            "confidence": "medium",
                            "evidence": (
                                f"helper {addr:#x} looks up 'print' "
                                f"and delegates to call helper "
                                f"{target:#x} (builtin print, "
                                f"{arity} arg(s))")}
        # Call helpers: vectorcall fast path ([callable+32]), code
        # object at [callable+16], tp_flags HAVE_VECTORCALL test and
        # PyCFunction_Type comparison.  A method-call helper first
        # does a getattro dispatch, then delegates to a call helper.
        call_marks = 0
        if "PyCFunction_Type" in got_refs:
            call_marks += 1
        if tp_flags_test:
            call_marks += 1
        if has_access(1, 32, "load"):
            call_marks += 1
        if has_access(1, 16, "load"):
            call_marks += 1
        slot_kind_names = {k for k, _op in slot_kinds}
        if "getattr" in slot_kind_names and depth < 2 \
                and call_marks < 2:
            for target in internal_calls:
                sub = self.classify(target, depth + 1)
                if sub["kind"] in ("call_generic", "call_obj",
                                   "call_objargs"):
                    return {"kind": "call_method_generic", "op": None,
                            "confidence": "medium",
                            "evidence": (f"helper {addr:#x} does "
                                         f"getattro then delegates "
                                         f"to a call helper")}
        if has_indirect and (call_marks >= 3
                             or (call_marks >= 2
                                 and "PyCFunction_Type" in got_refs
                                 and tp_flags_test)):
            return {"kind": "call_generic", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} is a vectorcall "
                                 f"call helper ({call_marks} marks)")}
        if "_PyType_Lookup" in plt_calls \
                and "getattr" in slot_kind_names:
            return {"kind": "getattr", "op": None,
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} looks up an "
                                 f"attribute (_PyType_Lookup + "
                                 f"tp_getattro slot)")}
        if has_indirect and not slot_kinds \
                and self.profile.arch != "x86_64" \
                and last_edx_imm is not None \
                and 0 <= last_edx_imm < len(_CMP_OPS) \
                and any(ins.mnemonic == "mov"
                        and len(ins.operands) == 2
                        and ins.operands[1]["kind"] == "mem"
                        and ins.operands[1].get("disp") == 200
                        and ins.operands[1].get("base")
                        for ins in insns):
            # tp_richcompare slot load + operator immediate in the
            # third argument register; the type pointer itself may
            # be lost to linear tracking across the long fast path.
            return {"kind": "richcompare",
                    "op": _CMP_OPS[last_edx_imm],
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} dispatches via "
                                 f"tp_richcompare slot "
                                 f"({_CMP_OPS[last_edx_imm]})")}
        if has_indirect and slot_kinds:
            kinds_seen = {k for k, _ in slot_kinds}
            # Inplace/binop dispatch helpers try the inplace slot
            # first, then the plain slot (and the reflected/sequence
            # variants) for the *same* operator.  When every slot
            # seen belongs to one operator family, the first slot
            # tried is the operation; the rest are fallbacks.
            first_kind, first_op = slot_kinds[0]
            if first_kind in ("inplace", "binop") and first_op:
                base_op = first_op.rstrip("=")
                family = {("inplace", base_op + "="),
                          ("binop", base_op),
                          ("len", None), ("truthy", None)}
                if all(tuple(s) in family for s in slot_kinds):
                    return {"kind": first_kind, "op": first_op,
                            "confidence": "medium",
                            "evidence": (f"helper {addr:#x} dispatches "
                                         f"via type slot "
                                         f"({first_kind} {first_op}, "
                                         f"same-operator fallbacks)")}
            if kinds_seen <= {"truthy", "len"} and "truthy" in kinds_seen:
                return {"kind": "truthy", "op": None,
                        "confidence": "medium",
                        "evidence": (f"helper {addr:#x} is a truthiness "
                                     f"check (nb_bool/sq_length)")}
            if len(kinds_seen) == 1:
                kind, op = slot_kinds[0]
                if kind == "richcompare" and op is None:
                    # The operator is loaded into edx before each
                    # tp_richcompare slot call; reflected paths swap
                    # the operands and mirror the operator.  Track
                    # argument provenance and normalise each call
                    # to the helper's own argument order.
                    origin2 = {reg: i for i, reg
                               in enumerate(arg_regs)}
                    edx_imm = None
                    slot_loaded = False
                    candidates = []
                    for ins in insns:
                        if ins.mnemonic == "mov" \
                                and len(ins.operands) == 2 \
                                and ins.operands[0]["kind"] == "reg":
                            dst = _canon_reg(ins.operands[0]["name"])
                            if ins.operands[1]["kind"] == "reg":
                                src = _canon_reg(
                                    ins.operands[1]["name"])
                                if src in origin2:
                                    origin2[dst] = origin2[src]
                                else:
                                    origin2.pop(dst, None)
                            else:
                                origin2.pop(dst, None)
                                if ins.operands[1]["kind"] == "mem" \
                                        and ins.operands[1].get(
                                            "disp") == 200:
                                    slot_loaded = True
                                if cmp_op_reg and dst == cmp_op_reg \
                                        and ins.operands[1][
                                            "kind"] == "imm" and 0 <= \
                                        ins.operands[1]["value"] <= 5:
                                    edx_imm = ins.operands[1]["value"]
                        if cmp_op_reg and ins.mnemonic == "xor" \
                                and len(ins.operands) == 2 \
                                and _canon_reg(
                                    ins.operands[0].get("name") or "") \
                                == cmp_op_reg \
                                and _canon_reg(
                                    ins.operands[1].get("name") or "") \
                                == cmp_op_reg:
                            edx_imm = 0
                        if ins.mnemonic in ("call", "jmp") \
                                and ins.operands \
                                and ins.operands[0]["kind"] in (
                                    "reg", "mem") and slot_loaded \
                                and edx_imm is not None:
                            cand = _CMP_OPS[edx_imm]
                            left_arg = origin2.get(arg_regs[0]) \
                                if arg_regs else None
                            right_arg = origin2.get(arg_regs[1]) \
                                if len(arg_regs) > 1 else None
                            if left_arg is not None \
                                    and right_arg is not None \
                                    and left_arg > right_arg:
                                cand = {"<": ">", "<=": ">=",
                                        ">": "<", ">=": "<=",
                                        "==": "==", "!=": "!="}[cand]
                            candidates.append(cand)
                            slot_loaded = False
                        if ins.mnemonic == "call":
                            for reg in list(origin2):
                                if reg in caller_saved:
                                    del origin2[reg]
                    if candidates:
                        # All dispatch paths normalise to the same
                        # operator; take the most common.
                        op = max(set(candidates),
                                 key=candidates.count)
                return {"kind": kind, "op": op, "confidence": "medium",
                        "evidence": (f"helper {addr:#x} dispatches via "
                                     f"type slot ({kind})")}
        semantic = []
        for name in plt_calls:
            c = self._classify_plt(name)
            if c["kind"] not in ("noise",):
                semantic.append((name, c))
        kinds = {c["kind"] for _, c in semantic}
        # print helper: writes to sys.stdout by name.
        if "stdout" in cstr_leas and kinds & {
                "call_objargs", "call_method_objargs", "getattr_cstr",
                "print"}:
            return {"kind": "print", "op": None, "confidence": "medium",
                    "evidence": f"helper {addr:#x} writes to 'stdout'"}
        # Method call helper: attribute lookup + call.
        if kinds and kinds <= {"getattr", "getattr_cstr", "call_obj",
                               "call_objargs", "call_method_objargs"} \
                and kinds & {"getattr", "getattr_cstr"} \
                and kinds & {"call_obj", "call_objargs",
                             "call_method_objargs"}:
            return {"kind": "call_method", "op": None,
                    "confidence": "medium",
                    "evidence": f"helper {addr:#x} does getattr+call"}
        # List/tuple builders: allocate + fill.
        if kinds and kinds <= {"list_new", "setitem", "dict_setitem"} \
                and "list_new" in kinds:
            return {"kind": "list_build", "op": None,
                    "confidence": "medium",
                    "evidence": f"helper {addr:#x} allocates and fills a list"}
        if kinds and kinds <= {"tuple_new", "setitem"} \
                and "tuple_new" in kinds:
            return {"kind": "tuple_build", "op": None,
                    "confidence": "medium",
                    "evidence": f"helper {addr:#x} allocates and fills a tuple"}
        # Module-variable accessor: loads exactly one module name
        # constant and performs a dict lookup (internal or PLT).
        name_consts = [v for _, v in const_loads if isinstance(v, str)
                       and _IDENT_RE.match(v)]
        if len(set(name_consts)) == 1 and len(insns) <= 220 \
                and kinds <= {"getitem", "unknown"}:
            return {"kind": "global_read", "op": None, "name": name_consts[0],
                    "confidence": "medium",
                    "evidence": (f"helper {addr:#x} loads module constant "
                                 f"{name_consts[0]!r} and looks it up")}
        if len(semantic) == 1 or (semantic and len(kinds) == 1):
            name, c = semantic[0]
            op = c.get("op")
            if c["kind"] == "richcompare" and richcompare_op:
                op = richcompare_op
            return {"kind": c["kind"], "op": op,
                    "confidence": "medium",
                    "evidence": f"helper {addr:#x} wraps {name}"}
        if semantic:
            names = sorted({n for n, _ in semantic})
            return {"kind": "unknown", "op": None, "confidence": "low",
                    "evidence": (f"helper {addr:#x} mixes semantic PLT "
                                 f"calls {names}")}
        # No semantic PLT: inherit from a single semantic callee.
        if depth < 2:
            sub = []
            for target in internal_calls:
                c = self.classify(target, depth + 1)
                if c["kind"] not in ("noise", "unknown"):
                    sub.append(c)
            sub_kinds = {c["kind"] for c in sub}
            if len(sub_kinds) == 1:
                c = sub[0]
                out = {"kind": c["kind"], "op": c.get("op"),
                       "confidence": "medium",
                       "evidence": (f"helper {addr:#x} delegates to "
                                    f"{c['evidence']}")}
                if c.get("name"):
                    out["name"] = c["name"]
                return out
            if len(sub_kinds) > 1:
                return {"kind": "unknown", "op": None, "confidence": "low",
                        "evidence": (f"helper {addr:#x} delegates to mixed "
                                     f"kinds {sorted(sub_kinds)}")}
        if plt_calls and all(n in _PLT_NOISE for n in plt_calls) \
                and not const_loads and len(insns) <= 220 \
                and not slot_kinds and not has_indirect:
            return {"kind": "noise", "op": None, "confidence": "medium",
                    "evidence": (f"helper {addr:#x} only calls plumbing "
                                 f"{sorted(set(plt_calls))}")}
        if not plt_calls and not internal_calls and not has_indirect \
                and not slot_kinds and len(insns) <= 48:
            # A tiny helper that calls nothing at all can only do
            # field/refcount plumbing (decref, cell clear, flag
            # store); it cannot perform a Python operation, which
            # would need a dispatch or an allocation call.
            return {"kind": "noise", "op": None, "confidence": "medium",
                    "evidence": (f"helper {addr:#x} is {len(insns)} "
                                 f"insns with no calls "
                                 f"(field/refcount plumbing)")}
        return {"kind": "unknown", "op": None, "confidence": "low",
                "evidence": (f"helper {addr:#x}: {len(insns)} insns, "
                             f"plt={sorted(set(plt_calls))}, "
                             f"internal_calls={len(internal_calls)}")}


# ------------------------------------------------------- symbolic executor

def _canon_reg(name: str) -> str:
    for table in (REG64,):
        if name in table:
            return name
    groups = [
        ("rax", "eax", "ax", "al", "ah"), ("rcx", "ecx", "cx", "cl", "ch"),
        ("rdx", "edx", "dx", "dl", "dh"), ("rbx", "ebx", "bx", "bl", "bh"),
        ("rsp", "esp", "sp", "spl"), ("rbp", "ebp", "bp", "bpl"),
        ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
    ]
    for g in groups:
        if name in g:
            return g[0]
    m = re.match(r"^(r\d+)[dwb]?$", name)
    if m:
        return m.group(1)
    return name


class _Env:
    __slots__ = ("regs", "slots", "local_values", "rsp_delta",
                 "rbp_offset", "last_cmp", "temp_values")

    def __init__(self):
        self.regs = {}
        self.slots = {}
        self.local_values = {}
        self.temp_values = {}
        self.rsp_delta = 0
        self.rbp_offset = None
        self.last_cmp = None  # (left_expr, right_expr)

    def copy(self):
        e = _Env()
        e.regs = dict(self.regs)
        e.slots = dict(self.slots)
        e.local_values = dict(self.local_values)
        e.temp_values = dict(self.temp_values)
        e.rsp_delta = self.rsp_delta
        e.rbp_offset = self.rbp_offset
        e.last_cmp = self.last_cmp
        return e


def _unbound_locals(lines, bound_names):
    """Locals read before definite assignment in structured lines.

    Only names assigned somewhere in the body (plus machine temps)
    are considered: a name never assigned here is a global/builtin
    load, not an unbound local.  Definite assignment is computed
    over the structured AST: both if/else branches, try/except
    clauses, and loop bodies (assignments inside a loop are not
    definite after it, but the loop target is bound inside).
    Returns names in first-read order.  Unparseable lines and
    pathological nesting return [] (bounded, never hangs).
    """
    try:
        tree = ast.parse("\n".join(lines))
    except (SyntaxError, RecursionError, MemoryError):
        return []
    assigned = set()
    comp_targets = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.comprehension):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    comp_targets.add(sub.id)
        if isinstance(node, ast.Name) and isinstance(
                node.ctx, ast.Store):
            assigned.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                               ast.ClassDef)):
            assigned.add(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            assigned.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                assigned.add((alias.asname or alias.name).split(".")[0])
    candidates = {n for n in assigned if n not in bound_names}
    # A name only ever bound as a comprehension target is bound by
    # the comprehension itself; if it is also assigned elsewhere it
    # stays a candidate.
    plain_stores = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign,
                             ast.For, ast.AsyncFor)):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and isinstance(
                        sub.ctx, ast.Store):
                    plain_stores.add(sub.id)
    candidates -= (comp_targets - plain_stores)
    if not candidates:
        return []
    unbound = []

    def note_reads(expr, bound):
        for node in ast.walk(expr):
            if isinstance(node, ast.Name) and isinstance(
                    node.ctx, ast.Load) and node.id in candidates \
                    and node.id not in bound \
                    and node.id not in unbound:
                unbound.append(node.id)

    def target_names(target):
        if isinstance(target, ast.Name):
            return {target.id}
        if isinstance(target, (ast.Tuple, ast.List)):
            out = set()
            for elt in target.elts:
                out |= target_names(elt)
            return out
        if isinstance(target, ast.Starred):
            return target_names(target.value)
        return set()

    def visit_block(stmts, bound):
        bound = set(bound)
        for stmt in stmts:
            bound = visit_stmt(stmt, bound)
        return bound

    def visit_stmt(stmt, bound):
        if isinstance(stmt, ast.If):
            note_reads(stmt.test, bound)
            body_bound = visit_block(stmt.body, bound)
            else_bound = visit_block(stmt.orelse, bound) \
                if stmt.orelse else set(bound)
            return body_bound & else_bound
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            note_reads(stmt.iter, bound)
            visit_block(stmt.body, bound | target_names(stmt.target))
            visit_block(stmt.orelse, bound)
            return bound
        if isinstance(stmt, ast.While):
            note_reads(stmt.test, bound)
            visit_block(stmt.body, bound)
            visit_block(stmt.orelse, bound)
            return bound
        if isinstance(stmt, ast.Try):
            body_bound = visit_block(stmt.body, bound)
            handler_bounds = []
            for handler in stmt.handlers:
                extra = {handler.name} if handler.name else set()
                handler_bounds.append(
                    visit_block(handler.body, bound | extra))
            visit_block(stmt.finalbody, bound)
            if stmt.orelse:
                return visit_block(stmt.orelse, body_bound)
            result = body_bound
            for hb in handler_bounds:
                result &= hb
            return result
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            bound = set(bound)
            for item in stmt.items:
                note_reads(item.context_expr, bound)
                if item.optional_vars is not None:
                    bound |= target_names(item.optional_vars)
            return visit_block(stmt.body, bound)
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)):
            for deco in stmt.decorator_list:
                note_reads(deco, bound)
            return bound | {stmt.name}
        # Simple statement: reads happen before its stores, except
        # augmented assignment which reads its target too.
        if isinstance(stmt, ast.AugAssign) and isinstance(
                stmt.target, ast.Name) and stmt.target.id in candidates \
                and stmt.target.id not in bound \
                and stmt.target.id not in unbound:
            unbound.append(stmt.target.id)
        note_reads(stmt, bound)
        stores = set()
        for node in ast.walk(stmt):
            if isinstance(node, ast.Name) and isinstance(
                    node.ctx, ast.Store):
                stores.add(node.id)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                stores.add(node.name)
        return bound | stores

    try:
        visit_block(tree.body, set(bound_names))
    except RecursionError:
        return []
    return unbound


class _FunctionLift:
    def __init__(self, binary: _Binary, module: str, func: dict,
                 consts: list, code_record, is_module: bool):
        self.binary = binary
        self.profile = binary.profile
        self.module = module
        self.func = func
        self.consts = consts
        self.is_module = is_module
        self.qualname = func.get("qualname") or func.get("name") or "?"
        self.arg_names = []
        self.arg_count = 0
        self.free_vars = []
        if code_record is not None:
            self.arg_names = [str(a) for a in
                              (getattr(code_record, "arg_names", ()) or ())]
            self.arg_count = int(getattr(code_record, "arg_count", 0) or 0)
            self.free_vars = [str(v) for v in
                              (getattr(code_record, "free_vars", ())
                               or ()) if _IDENT_RE.match(str(v))]
        # Function-creation events seen in this body (qualname,
        # defaults, kwdefaults), for the reconstruction stage:
        # defaults are proven by the creation call, not guessed
        # from constant adjacency.
        self.creation_events = []
        self.unknowns = []
        self.evidence = []
        self.blocks = {}          # addr -> {"stmts": [entry], "terminator": {}}
        self.block_insns = {}
        self.pending = {}         # pid -> {"expr", "consumed"}
        self._pid = 0
        self.slot_stores = {}     # slot key -> [(block_addr, entry)]
        self.promoted = {}        # slot key -> name
        self.locals_map = {}      # slot key -> variable name
        self.deadline = time.monotonic() + _TIME_BUDGET_S
        self.insns_executed = 0
        self.helper_confidences = []
        # Filled by _prescan: BSS cache-index slot -> global name for
        # inlined module-variable accessors, and callee-saved
        # registers whose Python values must be materialised as
        # assignments because they are read across blocks (loop
        # carried values, branch merges).
        self.global_index_slots = {}
        self.materialise_regs = set()
        self.pending_names = {}   # pending pid -> assigned name
        self._line_pids = {}      # (block addr, line) -> pending pid
        self.iter_loops = []      # recorded iterator-exhaustion edges
        self._alloc_fields = {}   # reg -> {disp: int} zero-init stores
        self._memcpy_log = []     # (dst, src, length) for arg arrays
        self._notimpl_names = set()  # vars proven to hold NotImplemented
        self._cmp_names = set()      # vars holding cmp/truthy results
        self._skipped_envs = {}      # pruned-branch side -> env

    # -- bookkeeping -------------------------------------------------
    def unknown(self, text: str):
        if self.is_module and not text.startswith("module-level:"):
            text = "module-level: " + text
        if text not in self.unknowns:
            self.unknowns.append(text)

    def note(self, text: str):
        if text not in self.evidence:
            self.evidence.append(text)

    def _new_pending(self, expr, stmts=None):
        self._pid += 1
        pid = self._pid
        self.pending[pid] = {"expr": expr, "consumed": False}
        if stmts is not None:
            stmts.append({"text": None, "pending": pid,
                          "slot_store": None, "expr": None})
        return ("pending", pid, expr)

    def _consume(self, expr, _seen=None):
        # Builder slots can reference themselves; walk each object
        # once so a cyclic expression cannot crash the lift.
        if _seen is None:
            _seen = set()
        if isinstance(expr, (tuple, list, dict)):
            if id(expr) in _seen:
                return
            _seen.add(id(expr))
        if isinstance(expr, tuple):
            if expr and expr[0] == "pending":
                if expr[1] in self.pending:
                    self.pending[expr[1]]["consumed"] = True
                self._consume(expr[2], _seen)
                return
            for part in expr[1:]:
                if isinstance(part, tuple):
                    self._consume(part, _seen)
                elif isinstance(part, list):
                    for p in part:
                        if isinstance(p, tuple):
                            self._consume(p, _seen)
                elif isinstance(part, dict):
                    for v in part.values():
                        if isinstance(v, tuple):
                            self._consume(v, _seen)

    def _unwrap(self, expr):
        while isinstance(expr, tuple) and expr and expr[0] == "pending":
            expr = expr[2]
        return expr

    # -- entry -------------------------------------------------------
    def run(self, blob: bytes, base_addr: int):
        insns = self.binary.decode_at(blob, base_addr,
                                      max_insns=_MAX_INSNS)
        # Attributed sizes often merge following functions; trim to
        # the proven extent so cold code of the next function does
        # not pollute this body.
        insns = insns[:_function_extent(insns, blob, self.profile)]
        if len(insns) >= _MAX_INSNS:
            self.unknown(f"instruction cap {_MAX_INSNS} reached")
        unknown_insns = [i for i in insns if i.unknown]
        if unknown_insns:
            self.unknown(f"{len(unknown_insns)} undecodable instruction "
                         f"byte(s), first at {unknown_insns[0].addr:#x}")
        self._split_blocks(insns, base_addr)
        self._detect_locals(insns)
        self._prescan(insns)
        self._execute(base_addr)
        return self._finalize(base_addr)

    def _prescan(self, insns):
        """Evidence scans that need the whole function up front.

        1. Inlined module-variable accessors: the fast path loads a
           cached dict-entry index from a BSS slot and reads the
           value out of the module dict entries; the slow path
           stores that index after a dict-keys lookup keyed by the
           variable-name constant.  The store site proves which
           name each index slot belongs to.
        2. Callee-saved registers written with a value and read in
           a different block: their writes are materialised as
           assignments so loop-carried / merged values survive
           structuring instead of whichever predecessor ran first.
        """
        # --- global cache-index slots -------------------------------
        reg_name = {}      # reg -> identifier string constant loaded
        pending_lookup = None  # name whose lookup just returned
        for ins in insns:
            ops = ins.operands
            if ins.mnemonic == "mov" and len(ops) == 2 \
                    and ops[0]["kind"] == "reg" \
                    and ops[1]["kind"] == "mem" \
                    and ops[1].get("rip_target") is not None:
                hit = self.binary.const_at(ops[1]["rip_target"])
                if hit is not None and isinstance(hit[1], str) \
                        and _IDENT_RE.match(hit[1]):
                    reg_name[_canon_reg(ops[0]["name"])] = hit[1]
                    continue
            if ins.mnemonic == "mov" and len(ops) == 2 \
                    and ops[0]["kind"] == "mem" \
                    and ops[0].get("rip_target") is not None \
                    and _canon_reg(ops[1].get("name") or "") \
                    == self.profile.ret_reg \
                    and pending_lookup is not None:
                slot = ops[0]["rip_target"]
                if slot not in self.global_index_slots:
                    self.global_index_slots[slot] = pending_lookup
                    self.note(
                        f"global cache-index slot {slot:#x} holds "
                        f"{pending_lookup!r} (slow-path dict lookup "
                        f"by name constant stores the index there)")
                pending_lookup = None
                continue
            if ins.mnemonic == "call" and ops \
                    and ops[0]["kind"] == "imm":
                target = ops[0]["value"]
                cls = self.binary.classify(target)
                if cls["kind"] in ("global_read_name", "dict_get_name") \
                        or "dict-keys" in cls.get("evidence", ""):
                    # The name constant travels in arg1 (dict-keys
                    # lookup) or arg0/arg1 (by-name lookup).
                    for reg in (list(self.profile.arg_regs[1:2])
                                + list(self.profile.arg_regs[:3])):
                        if reg in reg_name:
                            pending_lookup = reg_name[reg]
                            break
                else:
                    pending_lookup = None
                for reg in list(reg_name):
                    if reg in self.profile.caller_saved:
                        del reg_name[reg]
                continue
            if ins.mnemonic.startswith("j"):
                pending_lookup = None
        # --- materialised callee-saved registers --------------------
        writes = {}
        reads = {}
        for addr, block in self.block_insns.items():
            for ins in block:
                for pos, op in enumerate(ins.operands):
                    if op["kind"] == "reg":
                        reg = _canon_reg(op["name"])
                        if reg not in self.profile.callee_saved \
                                or reg == "rbp" \
                                and self._rbp_is_frame(insns):
                            continue
                        if pos == 0 and ins.mnemonic not in (
                                "cmp", "test", "push", "call", "jmp") \
                                and not ins.mnemonic.startswith("j"):
                            writes.setdefault(reg, set()).add(addr)
                        else:
                            reads.setdefault(reg, set()).add(addr)
                    elif op["kind"] == "mem":
                        for key in ("base", "index"):
                            if op.get(key):
                                reg = _canon_reg(op[key])
                                if reg in self.profile.callee_saved:
                                    reads.setdefault(reg, set()).add(addr)
        self._reg_write_blocks = writes
        # Loop-carried registers: written inside a back-edge region
        # (header .. branch source) and read there or after it.
        self._loop_carried_regs = set()
        self._loop_regions = []
        for addr, block in self.block_insns.items():
            for ins in block:
                if ins.mnemonic.startswith("j") and ins.operands \
                        and ins.operands[0]["kind"] == "imm":
                    header = ins.operands[0]["value"]
                    if header < addr and header in self.block_insns:
                        self._loop_regions.append((header, addr))
                        for reg, wb in writes.items():
                            if any(header <= b <= addr for b in wb) \
                                    and any(b >= header
                                            for b in reads.get(reg, ())):
                                self._loop_carried_regs.add(reg)
        for reg, write_blocks in writes.items():
            read_blocks = reads.get(reg, set())
            if read_blocks - write_blocks or len(write_blocks) > 1 \
                    and read_blocks:
                self.materialise_regs.add(reg)
        if self.materialise_regs:
            self.note("callee-saved registers materialised as "
                      "variables (read across blocks): "
                      + ", ".join(sorted(self.materialise_regs)))

    def _rbp_is_frame(self, insns):
        # rbp is the frame pointer only when the prologue sets it
        # from rsp; otherwise it is an ordinary callee-saved register
        # holding a Python value (common in loop bodies).
        cached = getattr(self, "_rbp_frame_cache", None)
        if cached is None:
            cached = any(
                len(ins.operands) == 2
                and ins.operands[0].get("name") == "rbp"
                and ((ins.mnemonic == "mov"
                      and ins.operands[1].get("name") == "rsp")
                     or (ins.mnemonic == "lea"
                         and ins.operands[1].get("kind") == "mem"
                         and ins.operands[1].get("base") == "rsp"))
                for ins in insns[:24])
            self._rbp_frame_cache = cached
        return cached

    def _split_blocks(self, insns, base_addr):
        by_addr = {i.addr: i for i in insns}
        leaders = {base_addr}
        for ins in insns:
            if ins.mnemonic.startswith("j") or ins.mnemonic == "ret":
                nxt = ins.addr + ins.size
                if nxt in by_addr:
                    leaders.add(nxt)
                for op in ins.operands:
                    if op["kind"] == "imm" and op["value"] in by_addr:
                        leaders.add(op["value"])
        self.jump_targets = set()
        for ins in insns:
            if ins.mnemonic.startswith("j"):
                for op in ins.operands:
                    if op["kind"] == "imm":
                        self.jump_targets.add(op["value"])
        ordered = sorted(leaders)
        for idx, start in enumerate(ordered):
            end = ordered[idx + 1] if idx + 1 < len(ordered) \
                else base_addr + sum(i.size for i in insns)
            block = [i for i in insns if start <= i.addr < end]
            if block:
                self.block_insns[start] = block
        if len(self.block_insns) > _MAX_BLOCKS:
            self.unknown(f"block cap {_MAX_BLOCKS} exceeded "
                         f"({len(self.block_insns)} blocks)")

    def _slot_key(self, env: _Env, mem: dict):
        """Normalised stack-slot key (int offset from entry rsp) or None."""
        base = _canon_reg(mem.get("base") or "")
        if mem.get("index"):
            return None
        disp = mem.get("disp", 0)
        if base == "rsp":
            return disp - env.rsp_delta
        if base == "rbp" and env.rbp_offset is not None:
            return env.rbp_offset + disp
        return None

    def _detect_locals(self, insns):
        """Find the locals-struct base from python_pars stores.

        Only the prologue is scanned: locals are stored before frame
        creation, and a linear scan past epilogues/branches corrupts
        the rsp accounting (that is how argument slots used to be
        mapped above the return address).  A 16-byte pair store of
        python_pars[i..i+1] outweighs single stores, which may be
        temporaries (e.g. the high half spilled by ``movhps``).
        """
        if not self.arg_names or self.is_module:
            return
        par_regs = {self.profile.pars_reg} \
            if self.profile.pars_reg else set()
        reg_par = {}       # reg -> python_pars index (single value)
        xmm_pair = {}      # xmm reg -> python_pars index of low half
        rsp_delta = 0
        rbp_offset = None
        scores = {}
        exact = {}         # (slot, pars index) -> count, pre-call
        seen_call = False

        def slot_key(mem):
            if mem.get("index"):
                return None
            if mem.get("base") == "rsp":
                return mem["disp"] - rsp_delta
            if mem.get("base") == "rbp" and rbp_offset is not None:
                return rbp_offset + mem["disp"]
            return None

        def add_candidate(base, weight):
            if base is not None and base < 0 and base % 8 == 0:
                scores[base] = scores.get(base, 0) + weight

        for ins in insns[:160]:
            ops = ins.operands
            mn = ins.mnemonic
            if mn == "ret":
                break
            if mn == "push":
                rsp_delta += 8
                continue
            if mn == "pop":
                break  # epilogue: prologue is over
            if mn in ("sub", "add") and len(ops) == 2 \
                    and ops[0].get("name") == "rsp" \
                    and ops[1]["kind"] == "imm":
                if mn == "add":
                    break  # stack teardown
                rsp_delta += ops[1]["value"]
                continue
            if mn == "lea" and len(ops) == 2 \
                    and ops[0].get("name") == "rbp" \
                    and ops[1].get("kind") == "mem" \
                    and ops[1].get("base") == "rsp":
                rbp_offset = -rsp_delta + ops[1].get("disp", 0)
                continue
            if mn == "mov" and len(ops) == 2:
                dst, src = ops
                if dst.get("name") == "rbp" and src.get("name") == "rsp":
                    rbp_offset = -rsp_delta
                elif dst["kind"] == "reg" and src["kind"] == "mem" \
                        and self.profile.pars_slot_key is not None \
                        and slot_key(src) == self.profile.pars_slot_key:
                    # cdecl: python_pars pointer loaded from its
                    # stack argument slot.
                    par_regs.add(_canon_reg(dst["name"]))
                elif dst["kind"] == "reg" and src["kind"] == "mem" \
                        and src.get("base") in par_regs \
                        and not src.get("index") \
                        and src.get("disp", 0) % 8 == 0:
                    idx = src["disp"] // 8
                    if 0 <= idx < max(self.arg_count, 1):
                        reg_par[_canon_reg(dst["name"])] = idx
                elif dst["kind"] == "reg" and src["kind"] == "reg":
                    s = _canon_reg(src["name"])
                    d = _canon_reg(dst["name"])
                    if s in par_regs:
                        par_regs.add(d)
                    if s in reg_par:
                        reg_par[d] = reg_par[s]
                    elif d in reg_par \
                            and d not in self.profile.callee_saved:
                        del reg_par[d]
                elif dst["kind"] == "mem" and src["kind"] == "reg":
                    idx = reg_par.get(_canon_reg(src["name"]))
                    if idx is not None:
                        key = slot_key(dst)
                        if key is not None:
                            add_candidate(key - 8 * idx, 1)
                            if not seen_call and key < 0:
                                exact[(key, idx)] = \
                                    exact.get((key, idx), 0) + 1
                continue
            if mn in ("movdqu", "movups", "movaps", "movdqa",
                      "movupd", "movapd") and len(ops) == 2:
                dst, src = ops
                if dst["kind"] == "reg" and src["kind"] == "mem" \
                        and src.get("base") in par_regs \
                        and not src.get("index") \
                        and src.get("disp", 0) % 8 == 0:
                    xmm_pair[dst["name"]] = src["disp"] // 8
                elif dst["kind"] == "mem" and src["kind"] == "reg" \
                        and src["name"] in xmm_pair:
                    key = slot_key(dst)
                    if key is not None:
                        add_candidate(key - 8 * xmm_pair[src["name"]], 3)
                continue
            if mn in ("movq", "movd") and len(ops) == 2:
                dst, src = ops
                if dst["kind"] == "reg" and src["kind"] == "reg" \
                        and src["name"] in xmm_pair:
                    reg_par[_canon_reg(dst["name"])] = \
                        xmm_pair[src["name"]]
                continue
            if mn == "movhlps" and len(ops) == 2 \
                    and ops[1].get("name") in xmm_pair:
                xmm_pair[ops[0]["name"]] = xmm_pair[ops[1]["name"]] + 1
                continue
            if mn in ("movhps", "movlps") and len(ops) == 2:
                dst, src = ops
                if dst["kind"] == "mem" and src["kind"] == "reg" \
                        and src["name"] in xmm_pair:
                    idx = xmm_pair[src["name"]] + \
                        (1 if mn == "movhps" else 0)
                    key = slot_key(dst)
                    if key is not None:
                        add_candidate(key - 8 * idx, 1)
                continue
            if mn == "call":
                seen_call = True
                for r in list(reg_par):
                    if r in self.profile.caller_saved:
                        del reg_par[r]
        if self.profile.arch != "x86_64" and exact:
            # -O2 scalar replacement can scatter/reorder the locals
            # struct fields on these targets; the exact pre-call
            # python_pars store slots are proven per argument.
            chosen = {}
            for (key, idx), count in exact.items():
                if idx not in chosen or count > chosen[idx][1]:
                    chosen[idx] = (key, count)
            seen = set()
            for idx, (key, _count) in sorted(chosen.items()):
                if idx >= len(self.arg_names):
                    continue
                name = self.arg_names[idx]
                if name in seen or not _IDENT_RE.match(name):
                    continue
                seen.add(name)
                self.locals_map[key] = name
            if self.locals_map:
                self.note("locals slots (exact python_pars stores) "
                          f"{self.locals_map}")
                return
        if not scores:
            return
        base = max(scores, key=lambda b: (scores[b], b))
        seen = set()
        for i, name in enumerate(self.arg_names):
            if name in seen or not _IDENT_RE.match(name):
                continue
            seen.add(name)
            self.locals_map[base + 8 * i] = name
        if self.locals_map:
            self.note(f"locals struct at stack offset {base:#x} mapped "
                      f"to {list(self.locals_map.values())}")

    # -- execution ---------------------------------------------------
    def _execute(self, base_addr):
        # The prescan is bounded by instruction count; the time
        # budget guards execution itself.
        self.deadline = time.monotonic() + _TIME_BUDGET_S
        entry_env = _Env()
        # impl(tstate, function, python_pars): the function object
        # carries closure cells (m_closure array) for free vars.
        # Register arches seed registers; cdecl seeds stack slots.
        entry_regs = self.profile.entry_regs
        entry_slots = self.profile.entry_slots
        if self.is_module:
            entry_regs = entry_regs[:1]
            entry_slots = entry_slots[:1]
        entry_env.regs = {reg_name: (tag,)
                          for reg_name, tag in entry_regs}
        entry_env.slots = {key: (tag,) for key, tag in entry_slots}
        for i in range(min(self.arg_count, len(self.arg_names))):
            entry_env.local_values[self.arg_names[i]] = \
                ("name", self.arg_names[i])
        ready = {base_addr: entry_env}
        done = set()
        steps = 0
        while ready and steps < _MAX_BLOCKS:
            if time.monotonic() > self.deadline:
                self.unknown("time budget exceeded during lifting")
                break
            addr = min(ready)
            env = ready.pop(addr)
            if addr in done or addr not in self.block_insns:
                continue
            done.add(addr)
            steps += 1
            successors = self._exec_block(addr, env)
            if successors:
                # Frame layout after the prologue, for isolated
                # handler-region execution.
                delta = max(succ_env.rsp_delta
                            for _a, succ_env in successors)
                if delta > getattr(self, "_frame_rsp_delta", 0):
                    self._frame_rsp_delta = delta
                    self._frame_rbp_offset = \
                        successors[0][1].rbp_offset
            for succ_addr, succ_env in successors:
                if succ_addr in self.block_insns and succ_addr not in done \
                        and succ_addr not in ready:
                    ready[succ_addr] = succ_env

    def _exec_block(self, addr, env: _Env):
        stmts = []
        self.blocks[addr] = {"stmts": stmts, "terminator": None}
        insns = self.block_insns[addr]
        successors = []
        terminator = {"kind": "fallthrough", "target": None,
                      "cond": None, "invert": False}
        for pos, ins in enumerate(insns):
            self.insns_executed += 1
            if self.insns_executed > _MAX_INSNS * 2:
                self.unknown("executed-instruction cap reached")
                break
            last = pos == len(insns) - 1
            flow = self._exec_insn(ins, env, stmts, addr)
            if flow is None:
                continue
            kind = flow[0]
            if kind == "jump":
                target = flow[1]
                terminator = {"kind": "jump", "target": target,
                              "cond": None, "invert": False}
                if target is not None:
                    successors.append((target, env.copy()))
                break
            if kind == "cond":
                _, target, cond_expr = flow
                fall = ins.addr + ins.size
                terminator = {"kind": "cond", "target": target,
                              "cond": _render(cond_expr), "invert": False,
                              "fall": fall}
                self._consume(cond_expr)
                successors.append((target, env.copy()))
                successors.append((fall, env.copy()))
                break
            if kind == "return":
                terminator = {"kind": "return", "target": None,
                              "cond": None, "invert": False}
                break
            if kind == "pruned":
                # Internal/error branch: continue on the chosen side.
                # Record the skipped side's environment: exception
                # handler regions are entered from there and are
                # executed in isolation later.
                target = flow[1]
                if ins.operands and ins.operands[0]["kind"] == "imm":
                    branch_target = ins.operands[0]["value"]
                    fall = ins.addr + ins.size
                    skipped = fall if target == branch_target \
                        else branch_target
                    if skipped not in self._skipped_envs:
                        self._skipped_envs[skipped] = env.copy()
                if target == ins.addr + ins.size:
                    continue
                terminator = {"kind": "jump", "target": target,
                              "cond": None, "invert": False}
                successors.append((target, env.copy()))
                break
        else:
            # Fell off the block end.
            nxt = insns[-1].addr + insns[-1].size if insns else None
            if nxt in self.block_insns:
                terminator = {"kind": "fallthrough", "target": nxt,
                              "cond": None, "invert": False}
                successors.append((nxt, env.copy()))
            else:
                terminator = {"kind": "return", "target": None,
                              "cond": None, "invert": False}
        self.blocks[addr]["terminator"] = terminator
        return successors

    # -- operand evaluation ------------------------------------------
    def _eval(self, env: _Env, op: dict, stmts, block_addr):
        kind = op["kind"]
        if kind == "imm":
            return ("int", op["value"])
        if kind == "reg":
            name = _canon_reg(op["name"])
            if name in env.regs:
                return env.regs[name]
            return ("unknown", f"register {name}")
        if kind == "mem":
            return self._eval_mem(env, op, stmts, block_addr)
        return ("unknown", "operand")

    def _cached_builtin_name(self, rip):
        """Builtin name cached in a BSS slot, proven by its fill.

        Compiled code caches builtin objects (e.g. ``format``) in a
        slot filled on the slow path by a C-string builtin lookup:
        ``lea rdi, "format"; call get_builtin; mov [slot], rax``.
        The name is only claimed when that exact fill pattern for
        this slot appears in the same function.
        """
        cache = getattr(self, "_builtin_cache", None)
        if cache is None:
            cache = self._builtin_cache = {}
        if rip in cache:
            return cache[rip]
        result = None
        for insns in self.block_insns.values():
            for i, ins in enumerate(insns):
                if ins.mnemonic != "mov" or len(ins.operands) != 2 \
                        or ins.operands[0]["kind"] != "mem" \
                        or ins.operands[0].get("rip_target") != rip:
                    continue
                window = insns[max(0, i - 8):i]
                if not any(w.mnemonic == "call" for w in window):
                    continue
                for w in window:
                    if w.mnemonic == "lea" and len(w.operands) == 2 \
                            and w.operands[1]["kind"] == "mem" \
                            and w.operands[1].get("rip_target") \
                            is not None:
                        text = self.binary.read_cstr(
                            w.operands[1]["rip_target"])
                        if text and _IDENT_RE.match(text):
                            result = text
        cache[rip] = result
        return result

    def _eval_mem(self, env, op, stmts, block_addr):
        rip = op.get("rip_target")
        if rip is not None:
            if rip in self.global_index_slots:
                return ("gindex", self.global_index_slots[rip])
            hit = self.binary.const_at(rip)
            if hit is not None:
                return self._const_expr(hit[1])
            symbol = self.binary.got_symbols.get(rip)
            if symbol is not None:
                expr = _got_symbol_expr(symbol)
                if expr is not None:
                    self.note(f"GOT slot {rip:#x} is {symbol} "
                              f"(relocation-proven)")
                    return expr
                return ("memload", ("addr", rip), 0)
            cached = self._cached_builtin_name(rip)
            if cached is not None:
                self.note(f"cache slot {rip:#x} holds builtin "
                          f"{cached!r} (cache-fill store from a "
                          f"C-string builtin lookup in this function)")
                return ("name", cached)
            return ("memload", ("addr", rip), 0)
        if op.get("segment") in ("fs", "gs"):
            # TLS load: stack canary / thread state pointer plumbing.
            return ("machine", "tls load")
        key = self._slot_key(env, op)
        if key is not None:
            if key in self.locals_map:
                name = self.locals_map[key]
                return env.local_values.get(name, ("name", name))
            if key in self.promoted:
                value = env.slots.get(key)
                if isinstance(value, tuple) and value \
                        and value[0] == "pending" \
                        and value[1] in self.pending_names:
                    return ("name", self.pending_names[value[1]])
                if isinstance(value, tuple) and value \
                        and value[0] in ("slotref", "constitems"):
                    return value
                return ("name", self.promoted[key])
            stores = self.slot_stores.get(key) or []
            if stores and any(b != block_addr for b, _ in stores):
                name = f"_tmp_{len(self.promoted) + 1}"
                self.promoted[key] = name
                if any(self._unwrap(e["expr"]) ==
                       ("name", "NotImplemented")
                       for _b, e in stores):
                    self._notimpl_names.add(name)
                self.note(f"stack slot {key:#x} promoted to {name} "
                          f"(loaded cross-block)")
                return ("name", name)
            if key in env.slots:
                return env.slots[key]
            return ("unknown", f"stack slot {key:#x}")
        base_name = op.get("base")
        if base_name:
            base_expr = env.regs.get(_canon_reg(base_name),
                                     ("unknown", f"register {base_name}"))
            base_expr = self._unwrap(base_expr)
            if base_expr == ("pars",) and not op.get("index"):
                disp = op.get("disp", 0)
                if disp % 8 == 0:
                    idx = disp // 8
                    if 0 <= idx < len(self.arg_names):
                        return ("name", self.arg_names[idx])
                    return ("unknown", f"python_pars[{idx}]")
            disp = op.get("disp", 0)
            if op.get("index"):
                index_expr = self._unwrap(env.regs.get(
                    _canon_reg(op["index"]), ("unknown", "index")))
                # Module-dict entry read: entries[index*16 + 8] is
                # the value slot of the cached global (the index
                # identity was proven by the slow-path store).
                if index_expr[0] == "gindex" and disp == 8:
                    return ("name", index_expr[1])
                if base_expr[0] == "gindex" and disp == 8:
                    return ("name", base_expr[1])
                return ("memload", base_expr, disp)
            if base_expr[0] == "gindex" and disp == 8:
                return ("name", base_expr[1])
            # Closure cells: the compiled-function object carries
            # its m_closure array at +224 (after m_closure_given);
            # cell i is free_vars[i], and a cell's value (ob_ref)
            # is at +16.  Both offsets are the documented object
            # layout, and the free-variable names come from the
            # code record -- nothing is guessed.
            if base_expr[0] == "function" and disp >= 224 \
                    and (disp - 224) % 8 == 0:
                idx = (disp - 224) // 8
                if idx < len(self.free_vars):
                    return ("cell", self.free_vars[idx])
                return ("memload", base_expr, disp)
            if base_expr[0] == "cell" and disp == 16:
                return ("name", base_expr[1])
            # Load through a stack-array pointer (lea of a slot):
            # the element lives in that slot.
            if base_expr[0] == "slotref" and disp % 8 == 0:
                return self._slot_value(env, base_expr[1] + disp,
                                        "stack array element")
            # Item load from a constant tuple/list (PyTuple_GET_ITEM
            # inlined: items start at +24, size at +16) or from a
            # builder under construction.
            if base_expr[0] in ("tuple", "list", "builder"):
                items = base_expr[1] if base_expr[0] != "builder" \
                    else base_expr[2]
                if disp == 16:
                    return ("int", len(items))
                if disp >= 24 and (disp - 24) % 8 == 0:
                    idx = (disp - 24) // 8
                    if idx < len(items) and items[idx] is not None:
                        return items[idx]
            if base_expr[0] == "constitems":
                items = base_expr[1]
                if disp >= 0 and disp % 8 == 0:
                    idx = disp // 8
                    if idx < len(items):
                        return items[idx]
            return ("memload", base_expr, disp)
        return ("unknown", "memory operand")

    def _const_expr(self, value):
        # CodeRecord detection without importing constants (duck type).
        if hasattr(value, "qualname") and hasattr(value, "arg_names"):
            return ("code", value.qualname)
        if isinstance(value, tuple):
            return ("tuple", [self._const_expr(v) for v in value])
        if isinstance(value, list):
            return ("list", [self._const_expr(v) for v in value])
        if isinstance(value, dict):
            return ("dict", [(self._const_expr(k), self._const_expr(v))
                             for k, v in value.items()])
        if isinstance(value, (set, frozenset)):
            return ("set", [self._const_expr(v) for v in value])
        if isinstance(value, (str, bytes, int, float, bool)) \
                or value is None:
            return ("const", value)
        if isinstance(value, type) and value.__module__ == "builtins" \
                and _IDENT_RE.match(value.__name__):
            return ("name", value.__name__)
        return ("unknown", f"constant of type {type(value).__name__}")

    def _snapshot_temp(self, env, expr):
        """Pure value behind a materialised register temp, if any.

        Array/builder slots read back later must not reference a
        temp register that will be reused for the next element.
        """
        unwrapped = self._unwrap(expr) \
            if isinstance(expr, tuple) else None
        if unwrapped and unwrapped[0] == "name" \
                and unwrapped[1] in env.temp_values:
            snapshot = env.temp_values[unwrapped[1]]
            if snapshot[0] in ("const", "name", "global",
                               "attr", "item", "tuple", "list"):
                return snapshot
        return expr

    def _store(self, env, op, expr, stmts, block_addr):
        if op["kind"] == "reg":
            name = _canon_reg(op["name"])
            if op.get("size", 64) < 64 and name in env.regs \
                    and self._unwrap(env.regs[name])[0] not in ("int",):
                # Partial-register write to a Python object pointer is
                # refcount/flag plumbing; keep the object expression.
                if op["size"] == 32:
                    env.regs[name] = expr
                return
            # A Python value written to a callee-saved register that
            # is read in another block (loop-carried value, branch
            # merge, value surviving a call) is materialised as an
            # assignment so structuring keeps every path's value
            # instead of whichever predecessor executed first.
            unwrapped = self._unwrap(expr) \
                if isinstance(expr, tuple) else None
            multi_write = len(getattr(self, "_reg_write_blocks", {})
                              .get(name, ())) > 1
            # Computed values (call/binop/ifexp/builder) and
            # constants of a multi-written register are
            # materialised; plain loads (name/attr/item) are only
            # materialised at branch merges of multi-written
            # registers, so type identity (int/str/...) and
            # transient attribute loads keep their expression.
            materialise = False
            if name in self.materialise_regs and unwrapped \
                    and _is_python_expr(unwrapped) \
                    and unwrapped != ("name", f"_v_{name}") \
                    and env.regs.get(name) != expr:
                if unwrapped[0] in ("call", "binop", "cmp", "ifexp",
                                    "tuple", "list", "dict", "set",
                                    "builder", "format", "unary",
                                    "truthy", "contains", "abs",
                                    "import"):
                    # Pending call results survive across blocks by
                    # construction; other computed values only need
                    # a variable when written at a branch merge of a
                    # multi-written register (loop-carried update).
                    materialise = (
                        expr[0] == "pending"
                        and (unwrapped[0] not in (
                            "binop", "cmp", "truthy", "unary",
                            "contains", "abs")
                            or multi_write
                            or re.search(r"\b(_v_\w+|_tmp_\d+)\b",
                                         _render(unwrapped)))) or (
                        not _expr_has_unknown(unwrapped)
                        and multi_write
                        and re.search(r"\b_v_" + name + r"\b",
                                      _render(unwrapped))) or (
                        unwrapped[0] in ("tuple", "list", "dict",
                                         "set", "builder", "ifexp")
                        and multi_write and block_addr in getattr(
                            self, "jump_targets", ()))
                elif unwrapped[0] == "const":
                    materialise = multi_write
                elif unwrapped[0] in ("name", "global"):
                    materialise = multi_write and block_addr in \
                        getattr(self, "jump_targets", ()) \
                        and not (unwrapped[0] == "name"
                                 and unwrapped[1]
                                 in _BUILTIN_TYPE_NAMES)
                elif unwrapped[0] in ("attr", "item"):
                    # A plain load written to a multi-written
                    # register at a branch target is one side of a
                    # merge (e.g. ``x = a.b if c else d``): without
                    # materialising it, the merge reads the register
                    # temp unbound on this path.  Transient loads in
                    # straight-line code stay inline.
                    materialise = multi_write and block_addr in \
                        getattr(self, "jump_targets", ()) \
                        and not _expr_has_unknown(unwrapped)
            if materialise:
                temp = f"_v_{name}"
                if unwrapped[0] in ("name", "global") and temp in \
                        env.temp_values \
                        and env.temp_values[temp][0] in (
                            "const", "binop", "call", "list", "tuple",
                            "dict", "set", "builder", "ifexp", "cmp",
                            "truthy", "unary") \
                        and not _expr_has_unknown(
                            env.temp_values[temp]):
                    # Frame-sync reload of another local into a
                    # register that already holds a materialised
                    # value (e.g. total overwritten by the limit
                    # parameter in the return cleanup block): keep
                    # the materialised value, emit nothing.
                    env.regs[name] = ("name", temp)
                    return
                self._consume(expr)
                if expr[0] == "pending":
                    self.pending_names[expr[1]] = temp
                if unwrapped == ("name", "NotImplemented"):
                    self._notimpl_names.add(temp)
                if unwrapped[0] in ("cmp", "truthy"):
                    self._cmp_names.add(temp)
                stmts.append({"text": f"{temp} = {_render(expr)}",
                              "pending": None, "slot_store": None,
                              "expr": None})
                env.temp_values[temp] = unwrapped
                env.regs[name] = ("name", temp)
                return
            env.regs[name] = expr
            if name == "rbp" and self.profile.arch != "x86_64" \
                    and self._unwrap(expr)[0] not in ("unknown",):
                env.rbp_offset = None
            return
        if op["kind"] != "mem":
            return
        rip = op.get("rip_target")
        if rip is not None:
            return  # global store: caches/flags, not a Python statement
        key = self._slot_key(env, op)
        if key is not None:
            # Keep the raw slot value in sync even for named locals:
            # argument/print arrays are read back through the slots.
            # A materialised register temp stored into an array
            # slot is snapshotted to its current pure value: the
            # register is routinely reused for the next element
            # (f-string parts), and reading the temp name back
            # would yield the last value for every slot.
            expr = self._snapshot_temp(env, expr)
            env.slots[key] = expr
            if key in self.locals_map:
                name = self.locals_map[key]
                self._assign_local(env, name, expr, stmts)
                return
            if key in self.promoted:
                self.slot_stores.setdefault(key, []).append(
                    (block_addr, {"expr": expr}))
                self._assign_local(env, self.promoted[key], expr, stmts)
                return
            entry = {"text": None, "pending": None,
                     "slot_store": key, "expr": expr}
            stmts.append(entry)
            self.slot_stores.setdefault(key, []).append((block_addr, entry))
            return
        # Store through a pointer: tuple/list builder slots, refcount
        # fields, exception state, frame fields -- mostly plumbing.
        base_name = op.get("base")
        if base_name:
            base_expr = self._unwrap(env.regs.get(
                _canon_reg(base_name), ("unknown", "ptr")))
            if not op.get("index"):
                disp = op.get("disp", 0)
                # Store into a closure cell's ob_ref (+16) is a
                # nonlocal assignment to that free variable.
                if base_expr[0] == "cell" and disp == 16:
                    self._assign_local(env, base_expr[1], expr, stmts)
                    return
                # Store through a stack-array pointer fills that
                # slot (call/print argument arrays are built this
                # way); record it like a direct slot store so the
                # call site can read the elements back.
                if base_expr[0] == "slotref" and disp % 8 == 0:
                    key = base_expr[1] + disp
                    expr = self._snapshot_temp(env, expr)
                    env.slots[key] = expr
                    if key in self.locals_map:
                        self._assign_local(
                            env, self.locals_map[key], expr, stmts)
                    elif key in self.promoted:
                        self.slot_stores.setdefault(key, []).append(
                            (block_addr, {"expr": expr}))
                        self._assign_local(
                            env, self.promoted[key], expr, stmts)
                    else:
                        entry = {"text": None, "pending": None,
                                 "slot_store": key, "expr": expr}
                        stmts.append(entry)
                        self.slot_stores.setdefault(key, []).append(
                            (block_addr, entry))
                    return
                # CPython tuple items start at offset 24, with the
                # size at +16.  A tuple allocated from the freelist
                # inline has no PyTuple_New call, so the first item
                # store through an unidentified pointer starts the
                # builder; only Python values count as items.
                if disp >= 24 and (disp - 24) % 8 == 0 \
                        and _is_python_expr(self._unwrap(expr)) \
                        and base_expr[0] in ("builder", "unknown",
                                             "memload", "machine",
                                             "addr"):
                    idx = (disp - 24) // 8
                    if base_expr[0] == "builder":
                        slots = base_expr[2]
                    else:
                        slots = []
                        env.regs[_canon_reg(base_name)] = \
                            ("builder", "tuple", slots)
                    while len(slots) <= idx:
                        slots.append(None)
                    slots[idx] = self._snapshot_temp(env, expr)
                    self._consume(expr)
                    return
                if disp == 16 and base_expr[0] == "builder" \
                        and self._unwrap(expr)[0] == "int":
                    size = self._unwrap(expr)[1]
                    slots = base_expr[2]
                    while len(slots) < size:
                        slots.append(None)
                    del slots[size:]
                    return
                # Empty-list allocation inlined from the freelist:
                # refcount 1 and size/ob_item/allocated (+16/+24/+32)
                # zeroed through a callee-saved register.  That field
                # set is PyListObject's; a tuple/dict allocation
                # does not zero exactly those three fields.
                if base_name and _canon_reg(base_name) \
                        in self.profile.callee_saved \
                        and self._unwrap(expr)[0] == "int" \
                        and disp in (0, 16, 24, 32):
                    reg = _canon_reg(base_name)
                    fields = self._alloc_fields.setdefault(reg, {})
                    fields[disp] = self._unwrap(expr)[1]
                    if fields.get(0) == 1 and fields.get(16) == 0 \
                            and fields.get(24) == 0 \
                            and fields.get(32) == 0 \
                            and base_expr[0] in ("unknown", "memload",
                                                 "machine"):
                        temp = f"_v_{reg}"
                        stmts.append({
                            "text": f"{temp} = []", "pending": None,
                            "slot_store": None, "expr": None})
                        env.regs[reg] = ("name", temp)
                        self.note(f"empty list allocated in {reg} "
                                  f"(freelist init: refcount 1, "
                                  f"size/ob_item/allocated zeroed)")
                        fields.clear()
                    return
            elif op.get("index") and op.get("disp", 0) == 0 \
                    and op.get("scale", 1) == 8:
                # Inlined list append fast path: store through the
                # ob_item array at the current size index,
                # items[size] = value where both loads come from
                # the same list object (+24 items, +16 size).
                index_expr = self._unwrap(env.regs.get(
                    _canon_reg(op["index"]), ("unknown", "index")))
                if base_expr[0] == "memload" and base_expr[2] == 24 \
                        and index_expr[0] == "memload" \
                        and index_expr[2] == 16 \
                        and self._unwrap(base_expr[1]) == \
                        self._unwrap(index_expr[1]) \
                        and _is_python_expr(
                            self._unwrap(base_expr[1])) \
                        and _is_python_expr(self._unwrap(expr)):
                    lst = base_expr[1]
                    self._consume(lst)
                    self._consume(expr)
                    stmts.append({
                        "text": f"{_render(lst)}.append("
                                f"{_render(expr)})",
                        "pending": None, "slot_store": None,
                        "expr": None})
                    self.note("inlined list append (ob_item[size] "
                              "store) recovered")
                    return
            if base_expr[0] in ("name", "attr", "item") \
                    and op.get("disp", 0) not in (0, 8) \
                    and op.get("disp", 0) < 64 \
                    and not (base_expr[0] == "name"
                             and base_expr[1].startswith(
                                 ("_tmp_", "_v_"))):
                # Direct C-struct field stores through a promoted
                # machine temp (frame/exception state) are plumbing;
                # through a real Python value they stay unknown.
                self.unknown(f"store through { _render(base_expr)}"
                             f"+{op.get('disp', 0)} not understood")

    def _assign_local(self, env, name, expr, stmts):
        unwrapped0 = self._unwrap(expr)
        if unwrapped0[0] in ("unknown", "machine", "memload") or (
                unwrapped0[0] == "binop"
                and _expr_has_unknown(unwrapped0)):
            # Frame-sync / spill reload of a local through a machine
            # value: not a Python assignment.
            env.local_values[name] = ("name", name)
            return
        if self._unwrap(expr) == ("name", name):
            env.local_values[name] = ("name", name)
            return
        current = env.local_values.get(name)
        if current is not None and self._unwrap(current) == self._unwrap(expr):
            return
        self._consume(expr)
        if isinstance(expr, tuple) and expr and expr[0] == "pending":
            self.pending_names[expr[1]] = name
        if self._unwrap(expr) == ("name", "NotImplemented"):
            self._notimpl_names.add(name)
        if self._unwrap(expr)[0] in ("cmp", "truthy"):
            self._cmp_names.add(name)
        env.local_values[name] = ("name", name)
        # Import assignment renders as an import statement.
        unwrapped = self._unwrap(expr)
        if unwrapped[0] == "import":
            stmts.append({"text": self._render_import(name, unwrapped),
                          "pending": None, "slot_store": None,
                          "expr": None})
            return
        if unwrapped[0] == "binop" and unwrapped[2] == ("name", name) \
                and unwrapped[1] in ("+", "-", "*", "/", "//", "%",
                                     "**", "&", "|", "^", "<<", ">>"):
            text = f"{name} {unwrapped[1]}= {_render(unwrapped[3])}"
        else:
            text = f"{name} = {_render(expr)}"
        stmts.append({"text": text, "pending": None,
                      "slot_store": None, "expr": None})

    def _render_import(self, target, expr):
        _, mod_name, fromlist = expr
        if fromlist:
            if target in fromlist:
                return f"from {mod_name} import {target}"
            return (f"from {mod_name} import "
                    f"{', '.join(fromlist)}  # bound as {target}")
        if target == mod_name.split(".")[0]:
            return f"import {mod_name}"
        return f"import {mod_name} as {target}"

    # -- instruction execution ----------------------------------------
    def _exec_insn(self, ins, env, stmts, block_addr):
        mn = ins.mnemonic
        ops = ins.operands
        if mn in ("nop", "endbr64", "endbr32", "int3", "hlt", "cld",
                  "std", "clc", "stc", "cmc", "leave", "pushf", "popf",
                  "cdqe", "cwde", "cqo", "cdq", "emms", "ud2", "salc",
                  "xlat", "lfence", "mfence", "sfence", "cpuid", "rdtsc"):
            if mn == "leave":
                env.rsp_delta = 8 if env.rbp_offset is not None else env.rsp_delta
            return None
        if mn == "push":
            expr = self._eval(env, ops[0], stmts, block_addr) if ops \
                else ("unknown", "push")
            env.rsp_delta += 8
            env.slots[-env.rsp_delta] = expr
            return None
        if mn == "pop":
            expr = env.slots.pop(-env.rsp_delta, ("unknown", "stack"))
            env.rsp_delta -= 8
            if ops:
                self._store(env, ops[0], expr, stmts, block_addr)
            return None
        if mn == "mov" and len(ops) == 2:
            dst, src = ops
            if dst.get("name") == "rbp" and src.get("name") == "rsp":
                env.rbp_offset = -env.rsp_delta
                env.regs["rbp"] = ("unknown", "frame pointer")
                return None
            if dst.get("name") == "rsp" and src.get("name") == "rbp" \
                    and env.rbp_offset is not None:
                env.rsp_delta = -env.rbp_offset
                return None
            expr = self._eval(env, src, stmts, block_addr)
            # xor reg,reg handled below; mov imm 0 to a stack slot
            # that held a Python value is usually clearing a temp.
            # Through a pointer it is a C field store (size/items
            # zeroing) and stays the integer 0.
            if expr == ("int", 0) and dst["kind"] == "mem" \
                    and self._slot_key(env, dst) is not None:
                expr = ("const", None)
            self._store(env, dst, expr, stmts, block_addr)
            return None
        if mn in ("movzx", "movsx", "movsxd") and len(ops) == 2:
            expr = self._eval(env, ops[1], stmts, block_addr)
            self._store(env, ops[0], expr, stmts, block_addr)
            return None
        if mn == "lea" and len(ops) == 2:
            dst, src = ops
            if dst.get("name") == "rbp" and src.get("kind") == "mem" \
                    and src.get("base") == "rsp" \
                    and not src.get("index"):
                env.rbp_offset = -env.rsp_delta + src.get("disp", 0)
                env.regs["rbp"] = ("unknown", "frame pointer")
                return None
            rip = src.get("rip_target")
            if rip is not None:
                hit = self.binary.const_at(rip)
                if hit is not None:
                    expr = self._const_expr(hit[1])
                else:
                    text = self.binary.read_cstr(rip)
                    expr = ("cstr", text) if text is not None \
                        else ("addr", rip)
                self._store(env, dst, expr, stmts, block_addr)
                return None
            # Address of a constant tuple's items (&PyTuple_GET_ITEM
            # (t, 0) for kw-value / argument arrays).
            base0 = src.get("base")
            if base0 and not src.get("index") \
                    and src.get("disp", 0) >= 24 \
                    and (src.get("disp", 0) - 24) % 8 == 0:
                base_expr0 = self._unwrap(env.regs.get(
                    _canon_reg(base0), ("unknown", base0)))
                if base_expr0[0] in ("tuple", "list"):
                    start = (src["disp"] - 24) // 8
                    expr = ("constitems", base_expr0[1][start:])
                    self._store(env, dst, expr, stmts, block_addr)
                    return None
            key = self._slot_key(env, src)
            if key is not None:
                if key in self.locals_map:
                    expr = ("slotref", key, ("name", self.locals_map[key]))
                elif key in self.promoted:
                    expr = ("slotref", key, ("name", self.promoted[key]))
                else:
                    expr = ("slotref", key,
                             env.slots.get(key, ("unknown", "slot")))
                self._store(env, dst, expr, stmts, block_addr)
                return None
            base = src.get("base")
            if base and not src.get("index") and src.get("disp", 0) == 0:
                expr = env.regs.get(_canon_reg(base), ("unknown", base))
                self._store(env, dst, expr, stmts, block_addr)
                return None
            if base and not src.get("index"):
                base_expr = self._unwrap(env.regs.get(
                    _canon_reg(base), ("unknown", base)))
                if base_expr[0] == "slotref" \
                        and src.get("disp", 0) % 8 == 0:
                    expr = ("slotref", base_expr[1] + src["disp"],
                            ("unknown", "stack array"))
                    self._store(env, dst, expr, stmts, block_addr)
                    return None
            # Address arithmetic on integers.
            parts = []
            if base:
                parts.append(env.regs.get(_canon_reg(base),
                                          ("unknown", base)))
            if src.get("index"):
                idx = env.regs.get(_canon_reg(src["index"]),
                                   ("unknown", "index"))
                if src.get("scale", 1) != 1:
                    idx = ("binop", "*", idx, ("int", src["scale"]))
                parts.append(idx)
            if src.get("disp"):
                parts.append(("int", src["disp"]))
            expr = parts[0] if parts else ("int", 0)
            for p in parts[1:]:
                expr = ("binop", "+", expr, p)
            # Address arithmetic on a global cache index stays an
            # index computation (entries + index*16 + 8).
            for p in parts:
                if self._unwrap(p)[0] == "gindex":
                    expr = self._unwrap(p)
                    break
            self._store(env, dst, expr, stmts, block_addr)
            return None
        if mn in ("add", "sub", "xor", "and", "or", "imul", "shl",
                  "shr", "sar", "rol", "ror") and len(ops) == 2:
            dst, src = ops
            if dst.get("name") == "rsp" and src["kind"] == "imm":
                if mn == "sub":
                    env.rsp_delta += src["value"]
                elif mn == "add":
                    env.rsp_delta -= src["value"]
                return None
            if mn == "xor" and dst["kind"] == "reg" \
                    and src["kind"] == "reg" \
                    and _canon_reg(dst["name"]) == _canon_reg(src["name"]):
                self._store(env, dst, ("int", 0), stmts, block_addr)
                return None
            left = self._eval(env, dst, stmts, block_addr)
            right = self._eval(env, src, stmts, block_addr)
            if self._unwrap(left)[0] == "gindex" \
                    or self._unwrap(right)[0] == "gindex":
                # Index scaling/offsetting for the dict-entry read.
                g = self._unwrap(left) \
                    if self._unwrap(left)[0] == "gindex" \
                    else self._unwrap(right)
                self._store(env, dst, g, stmts, block_addr)
                env.last_cmp = (g, ("int", 0))
                return None
            # Stack-array pointer arithmetic stays a slot pointer:
            # &array[i] computed as base+8*i, and the alloca
            # alignment mask (ptr & -8) does not move the array.
            left_u, right_u = self._unwrap(left), self._unwrap(right)
            if left_u[0] == "slotref" and right_u[0] == "int" \
                    and mn in ("add", "sub") and right_u[1] % 8 == 0:
                delta = right_u[1] if mn == "add" else -right_u[1]
                expr = ("slotref", left_u[1] + delta,
                        ("unknown", "stack array"))
                self._store(env, dst, expr, stmts, block_addr)
                env.last_cmp = (expr, ("int", 0))
                return None
            if left_u[0] == "slotref" and mn == "and" \
                    and right_u == ("int", -8):
                self._store(env, dst, left, stmts, block_addr)
                env.last_cmp = (left, ("int", 0))
                return None
            op_map = {"add": "+", "sub": "-", "xor": "^", "and": "&",
                      "or": "|", "imul": "*", "shl": "<<", "shr": ">>",
                      "sar": ">>", "rol": "<<", "ror": ">>"}
            if self._unwrap(left)[0] == "int" \
                    and self._unwrap(right)[0] == "int":
                a, b = self._unwrap(left)[1], self._unwrap(right)[1]
                try:
                    value = {"+" : a + b, "-": a - b, "^": a ^ b,
                             "&": a & b, "|": a | b, "*": a * b,
                             "<<": a << b if 0 <= b < 64 else 0,
                             ">>": a >> b if 0 <= b < 64 else 0}[op_map[mn]]
                except Exception:
                    value = 0
                expr = ("int", value)
            elif self._unwrap(left)[0] == "memload" \
                    and self._unwrap(right)[0] == "int":
                # Size/allocated field arithmetic (list capacity):
                # keep the field identity for branch recognition.
                expr = ("binop", op_map[mn], left, right)
            elif self._unwrap(left)[0] in ("memload", "addr", "unknown",
                                           "tstate", "pars") \
                    or self._unwrap(right)[0] in ("memload", "addr"):
                expr = ("unknown", f"{mn} on machine value")
            else:
                expr = ("binop", op_map[mn], left, right)
            self._store(env, dst, expr, stmts, block_addr)
            # ALU ops set the flags a following je/jne tests
            # (refcount immortal check: add eax,1; je skip).
            env.last_cmp = (expr, ("int", 0))
            return None
        if mn in ("inc", "dec", "neg", "not") and ops:
            cur = self._eval(env, ops[0], stmts, block_addr)
            if self._unwrap(cur)[0] == "int":
                v = self._unwrap(cur)[1]
                expr = ("int", {"inc": v + 1, "dec": v - 1,
                                "neg": -v, "not": ~v}[mn])
            elif mn in ("inc", "dec"):
                expr = ("binop", "+" if mn == "inc" else "-", cur,
                         ("int", 1))
            else:
                expr = ("unary", "-" if mn == "neg" else "~", cur)
            self._store(env, ops[0], expr, stmts, block_addr)
            if mn in ("inc", "dec"):
                env.last_cmp = (expr, ("int", 0))
            return None
        if mn in ("cmp", "test") and len(ops) == 2:
            left = self._eval(env, ops[0], stmts, block_addr)
            right = self._eval(env, ops[1], stmts, block_addr)
            if mn == "test":
                if self._unwrap(left) == self._unwrap(right):
                    env.last_cmp = (left, ("int", 0))
                else:
                    env.last_cmp = (("binop", "&", left, right),
                                    ("int", 0))
            else:
                env.last_cmp = (left, right)
            return None
        if mn == "call":
            self._exec_call(ins, env, stmts, block_addr)
            return None
        if mn == "jmp":
            target = ops[0]["value"] if ops and ops[0]["kind"] == "imm" \
                else None
            if target is None:
                self.unknown(f"indirect jump at {ins.addr:#x} "
                             f"(switch table?)")
                return ("jump", None)
            if target not in self.block_insns:
                # Tail call / jump out of the function.
                if target in self.binary.plt or (
                        self.profile.arch != "x86_64"
                        and target in self.binary.func_starts):
                    self._exec_call(ins, env, stmts, block_addr,
                                    target_override=target)
                    if self.profile.arch != "x86_64":
                        # A tail call's result is this function's
                        # result (call set the return register).
                        expr = env.regs.get(
                            self.profile.ret_reg,
                            ("unknown", "return value"))
                        self._emit_return(expr, stmts)
                    return ("return",)
                self.unknown(f"jump out of function to {target:#x}")
                return ("jump", None)
            return ("jump", target)
        if mn.startswith("j") and mn != "jmp":
            return self._exec_branch(ins, env, stmts, block_addr)
        if mn.startswith("set") and ops:
            cond = self._cond_expr(mn[3:], env)
            self._store(env, ops[0],
                        cond if cond is not None
                        else ("unknown", f"setcc {mn}"), stmts, block_addr)
            return None
        if mn.startswith("cmov") and len(ops) == 2:
            cond = self._cond_expr(mn[4:], env)
            src = self._eval(env, ops[1], stmts, block_addr)
            cur = self._eval(env, ops[0], stmts, block_addr)
            if cond is not None and not _expr_has_unknown(cond):
                self._consume(cond)
                expr = ("ifexp", cond, src, cur)
            elif _is_python_expr(self._unwrap(src)) \
                    and _is_python_expr(self._unwrap(cur)):
                # Machine condition (type/flag test) selecting
                # between Python values: the selection is plumbing
                # dispatch, but which value wins is not proven.
                expr = ("unknown", "cmov")
                self.unknown(f"conditional move with unknown "
                             f"condition at {ins.addr:#x}")
            else:
                expr = ("machine", "cmov")
            self._store(env, ops[0], expr, stmts, block_addr)
            return None
        if mn == "ret":
            expr = env.regs.get(self.profile.ret_reg,
                                ("unknown", "return value"))
            self._emit_return(expr, stmts)
            return ("return",)
        if mn == "xchg" and len(ops) == 2:
            a = self._eval(env, ops[0], stmts, block_addr)
            b = self._eval(env, ops[1], stmts, block_addr)
            self._store(env, ops[0], b, stmts, block_addr)
            self._store(env, ops[1], a, stmts, block_addr)
            return None
        if mn in ("movdqu", "movdqa", "movups", "movupd", "movaps",
                  "movapd", "movss", "movsd", "movhlps", "movhps",
                  "movlps", "movq", "movd", "pxor", "xorps",
                  "xorpd", "punpcklqdq") and len(ops) == 2:
            return self._exec_sse_move(mn, ops, env, stmts, block_addr)
        # Anything else (SSE, x87, misc): if it writes a register we
        # track, invalidate it; otherwise ignore.
        if ops and ops[0]["kind"] == "reg":
            name = _canon_reg(ops[0]["name"])
            if name in env.regs and mn not in ("movups", "movaps",
                                               "movd", "movq", "xorps",
                                               "pxor", "sse"):
                env.regs[name] = ("unknown", f"{mn} result")
        return None

    def _exec_sse_move(self, mn, ops, env, stmts, block_addr):
        """Track xmm registers as (low, high) expression pairs.

        Compiled code moves python_pars pairs, locals-struct pairs,
        call-argument arrays and tuple items through xmm registers;
        modelling only the low half loses the second argument.
        """
        dst, src = ops

        def as_pair(expr):
            if isinstance(expr, tuple) and expr[0] == "pair":
                return expr
            if isinstance(expr, tuple) and expr[0] == "parpair":
                idx = expr[1]
                lo = ("name", self.arg_names[idx]) \
                    if idx < len(self.arg_names) \
                    else ("unknown", f"python_pars[{idx}]")
                hi = ("name", self.arg_names[idx + 1]) \
                    if idx + 1 < len(self.arg_names) \
                    else ("unknown", f"python_pars[{idx + 1}]")
                return ("pair", lo, hi)
            return ("pair", expr, ("unknown", "xmm high half"))

        if mn in ("pxor", "xorps", "xorpd") and dst["kind"] == "reg" \
                and src["kind"] == "reg" \
                and dst["name"] == src["name"]:
            env.regs[dst["name"]] = ("pair", ("int", 0), ("int", 0))
            return None
        if src["kind"] == "mem" and dst["kind"] == "reg":
            base = src.get("base")
            base_expr = env.regs.get(_canon_reg(base), None) \
                if base else None
            if base_expr == ("pars",) and not src.get("index") \
                    and src.get("disp", 0) % 8 == 0:
                idx = src["disp"] // 8
                env.regs[dst["name"]] = as_pair(("parpair", idx))
                return None
            if base_expr == ("function",) and not src.get("index") \
                    and src.get("disp", 0) >= 224 \
                    and (src.get("disp", 0) - 224) % 8 == 0:
                # Closure-cell pair copied into the locals struct.
                idx = (src["disp"] - 224) // 8
                cells = [("cell", self.free_vars[i])
                         if i < len(self.free_vars)
                         else ("unknown", f"closure cell {i}")
                         for i in (idx, idx + 1)]
                env.regs[dst["name"]] = ("pair", cells[0], cells[1])
                return None
            key = self._slot_key(env, src)
            if key is not None and mn not in ("movss", "movsd"):
                lo = self._eval_mem(env, src, stmts, block_addr)
                hi_mem = dict(src)
                hi_mem["disp"] = src.get("disp", 0) + 8
                hi = self._eval_mem(env, hi_mem, stmts, block_addr)
                if mn == "movhps":
                    cur = as_pair(env.regs.get(dst["name"],
                                               ("unknown", "xmm")))
                    env.regs[dst["name"]] = ("pair", cur[1], lo)
                elif mn == "movlps":
                    cur = as_pair(env.regs.get(dst["name"],
                                               ("unknown", "xmm")))
                    env.regs[dst["name"]] = ("pair", lo, cur[2])
                else:
                    env.regs[dst["name"]] = ("pair", lo, hi)
                return None
            expr = self._eval_mem(env, src, stmts, block_addr)
            if mn == "movhps":
                cur = as_pair(env.regs.get(dst["name"],
                                           ("unknown", "xmm")))
                env.regs[dst["name"]] = ("pair", cur[1], expr)
            elif mn == "movlps":
                cur = as_pair(env.regs.get(dst["name"],
                                           ("unknown", "xmm")))
                env.regs[dst["name"]] = ("pair", expr, cur[2])
            else:
                env.regs[dst["name"]] = ("pair", expr,
                                         ("unknown", "xmm high half"))
            return None
        if dst["kind"] == "mem" and src["kind"] == "reg":
            pair = as_pair(env.regs.get(src["name"],
                                        ("unknown", "xmm")))
            if mn == "movhps":
                self._store(env, dst, pair[2], stmts, block_addr)
                return None
            if mn in ("movlps", "movss", "movsd", "movq", "movd"):
                self._store(env, dst, pair[1], stmts, block_addr)
                return None
            key = self._slot_key(env, dst)
            if key is not None:
                self._store_slot_key(env, key, pair[1], stmts,
                                     block_addr)
                self._store_slot_key(env, key + 8, pair[2], stmts,
                                     block_addr)
                return None
            # Pair store through a pointer (tuple items, frame
            # locals): store each half at its offset.
            self._store(env, dst, pair[1], stmts, block_addr)
            hi_mem = dict(dst)
            hi_mem["disp"] = dst.get("disp", 0) + 8
            if dst.get("rip_target") is not None:
                hi_mem["rip_target"] = dst["rip_target"] + 8
            self._store(env, hi_mem, pair[2], stmts, block_addr)
            return None
        if dst["kind"] == "reg" and src["kind"] == "reg":
            src_pair = as_pair(env.regs.get(src["name"],
                                            ("unknown", "xmm")))
            if mn == "movhlps":
                cur = as_pair(env.regs.get(dst["name"],
                                           ("unknown", "xmm")))
                env.regs[dst["name"]] = ("pair", src_pair[2], cur[2])
                return None
            if mn == "punpcklqdq":
                cur = as_pair(env.regs.get(dst["name"],
                                           ("unknown", "xmm")))
                env.regs[dst["name"]] = ("pair", cur[1], src_pair[1])
                return None
            if mn in ("movq", "movd"):
                if dst["name"].startswith("xmm"):
                    cur = as_pair(env.regs.get(dst["name"],
                                               ("unknown", "xmm")))
                    lo = env.regs.get(_canon_reg(src["name"]),
                                      ("unknown", src["name"]))
                    env.regs[dst["name"]] = ("pair", lo, cur[2])
                else:
                    env.regs[_canon_reg(dst["name"])] = src_pair[1]
                return None
            env.regs[dst["name"]] = src_pair
            return None
        return None

    def _store_slot_key(self, env, key, expr, stmts, block_addr):
        if key in self.locals_map:
            self._assign_local(env, self.locals_map[key], expr, stmts)
        elif key in self.promoted:
            self.slot_stores.setdefault(key, []).append(
                (block_addr, {"expr": expr}))
            self._assign_local(env, self.promoted[key], expr, stmts)
        else:
            env.slots[key] = expr
            entry = {"text": None, "pending": None,
                     "slot_store": key, "expr": expr}
            stmts.append(entry)
            self.slot_stores.setdefault(key, []).append(
                (block_addr, entry))

    def _emit_return(self, expr, stmts):
        unwrapped = self._unwrap(expr)
        if self.is_module:
            if unwrapped[0] in ("module", "moddict") \
                    or unwrapped == ("const", None) \
                    or unwrapped == ("int", 0):
                return
            self.unknown(f"module function returns {_render(expr)}")
            return
        if unwrapped == ("int", 0):
            stmts.append({"text": "# exception exit (NULL return)",
                          "pending": None, "slot_store": None,
                          "expr": None})
            self.unknown("exception-exit path returns NULL; "
                         "try/except structure not recovered here")
            return
        if unwrapped[0] in ("unknown", "memload", "addr", "tstate",
                            "pars", "slotref"):
            self.unknown(f"return value is {unwrapped[0]} "
                         f"({ _render(expr)})")
        self._consume(expr)
        stmts.append({"text": f"return {_render(expr)}",
                      "pending": None, "slot_store": None, "expr": None})

    # -- branches ------------------------------------------------------
    def _cond_expr(self, cc: str, env):
        if env.last_cmp is None:
            return None
        left, right = env.last_cmp
        l, r = self._unwrap(left), self._unwrap(right)
        # Truthiness helper returns -1 (exception) / 0 / 1.
        if l[0] == "truthy" and r == ("int", 1):
            if cc == "e":
                return l[1]
            if cc == "ne":
                return ("unary", "not", l[1])
        if l[0] == "truthy" and r == ("int", 0):
            if cc == "e":
                return ("unary", "not", l[1])
            if cc == "ne":
                return l[1]
        # isinstance/bool status: -1 exception, 0 false, 1 true.
        if l[0] == "call" and l[1] in (("name", "isinstance"),
                                       ("name", "bool")) \
                and r in (("int", 0), ("int", 1)):
            truthy_when_equal = r == ("int", 1)
            if cc == "e":
                return left if truthy_when_equal else \
                    ("unary", "not", left)
            if cc == "ne":
                return ("unary", "not", left) if truthy_when_equal \
                    else left
        # Rich-compare bool enum: 0 false, 1 true, 2 exception.
        if l[0] == "cmp" and r == ("int", 1):
            if cc == "e":
                return left
            if cc == "ne":
                return ("unary", "not", left)
        if l[0] == "cmp" and r == ("int", 0):
            if cc == "e":
                return ("unary", "not", left)
            if cc == "ne":
                return left
        # Truthiness / None checks.
        if r == ("int", 0) and _is_python_expr(l):
            if cc == "e":
                return ("cmp", "is", left, ("const", None)) \
                    if l[0] in ("name", "attr", "item") \
                    else ("unary", "not", left)
            if cc == "ne":
                return ("cmp", "is not", left, ("const", None)) \
                    if l[0] in ("name", "attr", "item") else left
        op_map = {"e": "==", "ne": "!=", "l": "<", "ge": ">=",
                  "le": "<=", "g": ">", "b": "<", "ae": ">=",
                  "be": "<=", "a": ">"}
        if cc in op_map:
            return ("cmp", op_map[cc], left, right)
        if cc == "s":
            return ("cmp", "<", left, ("int", 0))
        if cc == "ns":
            return ("cmp", ">=", left, ("int", 0))
        return None

    def _is_internal_branch(self, env, cc):
        """(is_internal, continue_is_target) for plumbing branches."""
        if env.last_cmp is None:
            return False, False
        left, right = env.last_cmp
        l, r = self._unwrap(left), self._unwrap(right)
        # Status check on a statement-level operation: error
        # propagation.  Bool helpers succeed nonzero; direct CPython
        # API calls succeed with 0 and fail with -1.
        if l[0] == "status" and r[0] == "int":
            polarity, value = l[1], r[1]
            if polarity == "bool" and value in (0, 1) \
                    and cc in ("e", "ne"):
                success_when_equal = value == 1
                return True, (cc == "e") == success_when_equal
            if polarity == "int" and value in (0, -1):
                if cc in ("e", "ne"):
                    success_when_equal = value == 0
                    return True, (cc == "e") == success_when_equal
                if cc == "s":
                    return True, False
                if cc == "ns":
                    return True, True
        # NULL check on a fresh call result: exception propagation.
        # Status-returning calls (isinstance/bool) compare against
        # 0/1 as the semantic condition, not as NULL.
        if left[0] == "pending" and r == ("int", 0) and cc in ("e", "ne") \
                and not (l[0] == "call" and l[1] in (
                    ("name", "isinstance"), ("name", "bool"))):
            return True, cc == "ne"
        # Rich-compare exception enum value 2.
        if l[0] == "cmp" and r in (("int", 2), ("int", -1)) \
                and cc in ("e", "ne"):
            return True, cc == "ne"
        # Truthiness exception value -1.
        if l[0] == "truthy" and r == ("int", -1) and cc in ("e", "ne"):
            return True, cc == "ne"
        # Materialised cmp/truthy result vs its error enum (-1/2).
        if l[0] == "name" and l[1] in self._cmp_names \
                and r in (("int", -1), ("int", 2)) \
                and cc in ("e", "ne"):
            return True, cc == "ne"
        # isinstance/truthiness helper status vs error enum -1.
        if left[0] == "pending" and r == ("int", -1) \
                and cc in ("e", "ne") and l[0] == "call" \
                and l[1] in (("name", "isinstance"),
                             ("name", "bool")):
            return True, cc == "ne"
        # Comparison against NotImplemented / NULL fresh results.
        if left[0] == "pending" and r[0] in ("addr", "memload") \
                and cc in ("e", "ne"):
            return True, cc == "ne"
        def is_notimpl(e):
            return e == ("name", "NotImplemented") or (
                e[0] == "name" and e[1] in self._notimpl_names)
        if is_notimpl(r) and cc in ("e", "ne"):
            # Binary-op dispatch: try the other operand on
            # NotImplemented; the semantic result is the non-equal side.
            return True, cc == "ne"
        if is_notimpl(l) and cc in ("e", "ne"):
            return True, cc == "ne"
        # Global cache-index sign check (negative = not cached).
        if l[0] == "gindex" and r[0] == "int":
            return True, False
        # Refcount / type-pointer / flag checks on machine values.
        def has_memload(e):
            if not isinstance(e, tuple) or not e:
                return False
            if e[0] in ("memload", "addr"):
                return True
            return any(has_memload(p) for p in e[1:]
                       if isinstance(p, tuple))
        if has_memload(l) or has_memload(r):
            return True, False
        if _expr_has_unknown(l) and r[0] == "int":
            return True, False
        if l[0] in ("unknown", "tstate", "pars", "slotref") \
                and r[0] in ("int", "unknown", "addr"):
            return True, False
        # Cached-builtin NULL check: a named value compared against
        # the integer 0 (not None) is a cache-fill check.
        if l[0] == "name" and r == ("int", 0) and cc in ("e", "ne"):
            return True, cc == "ne"
        return False, False

    def _exec_branch(self, ins, env, stmts, block_addr):
        cc = ins.mnemonic[1:]
        target = ins.operands[0]["value"] \
            if ins.operands and ins.operands[0]["kind"] == "imm" else None
        fall = ins.addr + ins.size
        if target is None or target not in self.block_insns:
            self.unknown(f"branch out of function at {ins.addr:#x} "
                         f"to {target!r}")
            return ("pruned", fall)
        # Constant-condition branch (refcount/flag checks folded to
        # int constants): follow the proven side only.
        if env.last_cmp is not None:
            l = self._unwrap(env.last_cmp[0])
            r = self._unwrap(env.last_cmp[1])
            if l[0] == "int" and r[0] == "int":
                taken = {"e": l[1] == r[1], "ne": l[1] != r[1],
                         "l": l[1] < r[1], "ge": l[1] >= r[1],
                         "le": l[1] <= r[1], "g": l[1] > r[1],
                         "b": (l[1] & 0xFFFFFFFFFFFFFFFF)
                         < (r[1] & 0xFFFFFFFFFFFFFFFF),
                         "ae": (l[1] & 0xFFFFFFFFFFFFFFFF)
                         >= (r[1] & 0xFFFFFFFFFFFFFFFF),
                         "be": (l[1] & 0xFFFFFFFFFFFFFFFF)
                         <= (r[1] & 0xFFFFFFFFFFFFFFFF),
                         "a": (l[1] & 0xFFFFFFFFFFFFFFFF)
                         > (r[1] & 0xFFFFFFFFFFFFFFFF),
                         "s": l[1] < 0, "ns": l[1] >= 0}.get(cc)
                if taken is not None:
                    return ("pruned", target if taken else fall)
        # Iterator exhaustion: a NULL check on a fresh next() result
        # whose handler checks StopIteration is the for-loop exit,
        # not generic exception plumbing.  Record it; _finalize
        # rewrites the header into a for marker once the exit block
        # is known, and meanwhile both sides execute.
        if cc in ("e", "ne") and env.last_cmp is not None:
            left, right = env.last_cmp
            if left[0] == "pending" and self._unwrap(right) == ("int", 0):
                expr = self._unwrap(left)
                if expr[0] == "call" and expr[1] == ("name", "next") \
                        and len(expr[2]) == 1:
                    name = self.pending_names.get(left[1])
                    handler = target if cc == "e" else fall
                    body = fall if cc == "e" else target
                    self.iter_loops.append({
                        "header": block_addr, "handler": handler,
                        "body": body, "name": name,
                        "iterator": expr[2][0], "exit": None})
                    cond_name = name or "_nuitka_next_value"
                    cond = ("cmp", "is", ("name", cond_name),
                            ("const", None))
                    if cc == "ne":
                        cond = ("cmp", "is not", ("name", cond_name),
                                ("const", None))
                    return ("cond", target, cond)
        # StopIteration match inside the exhaustion handler: the
        # equal side is the loop exit; record and follow it.
        if cc in ("e", "ne") and env.last_cmp is not None:
            for side in env.last_cmp:
                s = self._unwrap(side)
                if s == ("name", "StopIteration") or (
                        s[0] == "memload" and (
                            self._unwrap(s[1]) ==
                            ("name", "StopIteration")
                            or (isinstance(s[1], tuple)
                                and s[1][0] == "addr"
                                and self.binary.got_symbols.get(
                                    s[1][1]) ==
                                "PyExc_StopIteration"))):
                    exit_addr = target if cc == "e" else fall
                    for loop in self.iter_loops:
                        if loop["exit"] is None:
                            loop["exit"] = exit_addr
                    self.note(f"StopIteration match at {ins.addr:#x}; "
                              f"loop exit is {exit_addr:#x}")
                    return ("pruned", exit_addr)
        # List-append capacity check: size (+16) vs allocated (+32)
        # of the same list.  The fast side stores the item; the
        # other side reallocates and rejoins.  Follow the fast side
        # so the append store is the semantic statement.
        if env.last_cmp is not None and cc in (
                "g", "ge", "l", "le", "a", "ae", "b", "be"):
            def field_disp(expr):
                expr = self._unwrap(expr)
                if expr[0] == "memload" and expr[2] in (16, 32):
                    return expr[2], self._unwrap(expr[1])
                if expr[0] == "binop":
                    for part in (expr[2], expr[3]):
                        disp, base = field_disp(part)
                        if disp:
                            return disp, base
                return None, None
            ld, lb = field_disp(env.last_cmp[0])
            rd, rb = field_disp(env.last_cmp[1])
            if ld and rd and ld != rd and lb == rb:
                # Follow the side that stores the item without a
                # reallocation call; both sides rejoin the body.
                def side_score(start):
                    score = 0
                    addr = start
                    for _ in range(5):
                        block = self.block_insns.get(addr)
                        if not block:
                            break
                        nxt = None
                        for b_ins in block:
                            if b_ins.mnemonic == "mov" \
                                    and len(b_ins.operands) == 2 \
                                    and b_ins.operands[0]["kind"] \
                                    == "mem" \
                                    and b_ins.operands[0].get("index") \
                                    and b_ins.operands[0].get(
                                        "scale") == 8:
                                score += 10
                            if b_ins.mnemonic == "call" \
                                    and b_ins.operands \
                                    and b_ins.operands[0]["kind"] \
                                    in ("reg", "mem"):
                                score -= 10
                            if b_ins.mnemonic == "jmp" \
                                    and b_ins.operands \
                                    and b_ins.operands[0]["kind"] \
                                    == "imm":
                                nxt = b_ins.operands[0]["value"]
                            if b_ins.mnemonic == "ret":
                                return score
                        if nxt is None:
                            # Fallthrough to the next block in
                            # address order after this one.
                            ends = [i.addr + i.size for i in block]
                            nxt = max(ends) if ends else None
                            if nxt not in self.block_insns:
                                break
                        addr = nxt
                    return score
                continue_addr = target \
                    if side_score(target) > side_score(fall) else fall
                self.note(f"list capacity check at {ins.addr:#x}; "
                          f"following append fast path")
                return ("pruned", continue_addr)
        internal, continue_is_target = self._is_internal_branch(env, cc)
        if internal:
            # Explicit exception checks already chose the side; for
            # type/refcount plumbing choose the side that actually
            # performs the operation (fast path) over the slow/error
            # path, scored by semantic calls reachable from each side.
            explicit = env.last_cmp is not None and (
                env.last_cmp[0][0] == "pending"
                or self._unwrap(env.last_cmp[0])[0]
                in ("cmp", "truthy", "status")
                or (self._unwrap(env.last_cmp[0])[0] == "name"
                    and self._unwrap(env.last_cmp[0])[1]
                    in self._cmp_names))
            if explicit:
                continue_addr = target if continue_is_target else fall
            elif target < ins.addr and env.last_cmp is not None \
                    and self._unwrap(env.last_cmp[0])[0] == "memload" \
                    and self._unwrap(env.last_cmp[0])[2] == 128:
                # Frame-locals dict NULL check at a loop back edge:
                # the target is the loop header; the fallthrough
                # syncs locals into the frame dict (traceback
                # plumbing) and rejoins the same header.
                continue_addr = target if cc == "e" else fall
            else:
                # The fast path is the fallthrough in compiled code;
                # the out-of-line target is the slow/error path even
                # though it eventually rejoins the body.
                continue_addr = fall
            skipped = fall if continue_addr == target else target
            self.note(f"pruned internal/error branch at {ins.addr:#x} "
                      f"(skipped {skipped:#x})")
            if continue_addr == fall:
                return ("pruned", fall)
            return ("pruned", continue_addr)
        cond = self._cond_expr(cc, env)
        if cond is None:
            self.unknown(f"unrecognised condition at {ins.addr:#x} "
                         f"({ins.mnemonic})")
            return ("pruned", fall)
        if _expr_has_unknown(cond):
            rendered = _render(cond)
            if any(tag in rendered for tag in (
                    "plumbing result", "machine", "memory load",
                    "register ")):
                # Frame-sync / machine-state check: plumbing.
                self.note(f"pruned machine condition at "
                          f"{ins.addr:#x}")
                return ("pruned", fall)
            self.unknown(f"condition at {ins.addr:#x} contains an "
                         f"unknown value: {rendered}")
        return ("cond", target, cond)

    def _side_score(self, start, max_blocks=14):
        """Score a CFG side: semantic calls and returns, minus size."""
        seen = set()
        stack = [start]
        score = 0.0
        while stack and len(seen) < max_blocks:
            addr = stack.pop()
            if addr in seen or addr not in self.block_insns:
                continue
            seen.add(addr)
            score -= 0.05
            for ins in self.block_insns[addr]:
                if ins.mnemonic == "ret":
                    score += 2.0
                elif ins.mnemonic == "call" and ins.operands \
                        and ins.operands[0]["kind"] == "imm":
                    c = self.binary.classify(ins.operands[0]["value"])
                    if c["kind"] not in ("noise", "unknown"):
                        score += 3.0
                    elif c["kind"] == "unknown":
                        score -= 0.5
                elif ins.mnemonic.startswith("j"):
                    for op in ins.operands:
                        if op["kind"] == "imm":
                            stack.append(op["value"])
                    nxt = ins.addr + ins.size
                    if nxt in self.block_insns:
                        stack.append(nxt)
        return score

    def _block_has_semantics(self, addr, depth=0):
        if depth > 2 or addr not in self.block_insns:
            return False
        for ins in self.block_insns[addr]:
            if ins.mnemonic == "call" and ins.operands \
                    and ins.operands[0]["kind"] == "imm":
                c = self.binary.classify(ins.operands[0]["value"])
                if c["kind"] not in ("noise", "unknown"):
                    return True
        return False

    # -- calls ---------------------------------------------------------
    def _call_operands(self, env):
        ops = [env.regs.get(r, ("unknown", f"register {r}"))
               for r in self.profile.arg_regs]
        for i in range(4):
            key = -env.rsp_delta + 8 * i
            if key in env.slots:
                ops.append(env.slots[key])
            else:
                break
        return ops

    def _record_creation(self, qual, operands, code_pos):
        """Record a function-creation event with its defaults.

        ``operands[code_pos]`` is the code constant; the next two
        operands are the defaults tuple and kwdefaults dict (or
        None).  Only literal-renderable defaults are recorded;
        anything else stays unrecorded rather than guessed.
        """
        def literal_list(expr):
            expr = self._unwrap(expr) if expr is not None else None
            if expr is None or expr == ("const", None) \
                    or expr == ("int", 0):
                return []
            if expr[0] in ("tuple", "list"):
                rendered = []
                for item in expr[1]:
                    item = self._unwrap(item)
                    if item[0] != "const":
                        return None
                    rendered.append(_render(item))
                return rendered
            return None

        def literal_dict(expr):
            expr = self._unwrap(expr) if expr is not None else None
            if expr is None or expr == ("const", None) \
                    or expr == ("int", 0):
                return {}
            if expr[0] == "dict":
                out = {}
                for key, value in expr[1]:
                    name = _const_str(self._unwrap(key))
                    value = self._unwrap(value)
                    if name is None or value[0] != "const":
                        return None
                    out[name] = _render(value)
                return out
            return None

        # Operand order varies by creation-helper shape: the
        # defaults tuple may precede the code operand (name,
        # qualname, defaults, doc, ...) or follow it (impl, name,
        # qualname, code, defaults, ...).  Scan for the first
        # literal tuple / dict operand instead of assuming a slot.
        defaults = None
        kwdefaults = None
        for operand in operands:
            if defaults is None:
                candidate = literal_list(operand)
                if candidate:
                    defaults = candidate
            if kwdefaults is None:
                candidate = literal_dict(operand)
                if candidate:
                    kwdefaults = candidate
        if defaults is None and code_pos + 1 < len(operands):
            defaults = literal_list(operands[code_pos + 1])
        event = {"qualname": qual, "defaults": defaults,
                 "kwdefaults": kwdefaults}
        if event not in self.creation_events:
            self.creation_events.append(event)
            self.note(f"creation event for {qual}: "
                      f"defaults={defaults} kwdefaults={kwdefaults}")

    def _exec_call(self, ins, env, stmts, block_addr,
                   target_override=None):
        target = target_override
        if target is None and ins.operands:
            op = ins.operands[0]
            if op["kind"] == "imm":
                target = op["value"]
            elif op["kind"] in ("reg", "mem"):
                if op["kind"] == "reg":
                    expr = env.regs.get(_canon_reg(op["name"]),
                                        ("unknown", "callable"))
                else:
                    expr = self._eval_mem(env, op, stmts, block_addr)
                slot = _slot_kind(self._unwrap(expr))
                operands = self._call_operands(env)
                # Indirect call through a GOT slot (or a register
                # loaded from one): the relocation names the CPython
                # API function, so classify by that name.
                got_name = None
                if op["kind"] == "mem" and op.get("rip_target") \
                        is not None:
                    got_name = self.binary.got_symbols.get(
                        op["rip_target"])
                elif self._unwrap(expr)[0] == "memload" \
                        and isinstance(self._unwrap(expr)[1], tuple) \
                        and self._unwrap(expr)[1][0] == "addr":
                    got_name = self.binary.got_symbols.get(
                        self._unwrap(expr)[1][1])
                if got_name:
                    classification = self.binary._classify_plt(got_name)
                    if classification["kind"] != "unknown":
                        self.note(f"indirect GOT call at {ins.addr:#x} "
                                  f"is {got_name} "
                                  f"(relocation-proven)")
                        result = self._apply_call(
                            classification["kind"], classification,
                            operands, env, stmts, ins, 0)
                        self._after_call(env, result, stmts)
                        return
                # Inlined vectorcall with keyword names:
                # callable(rdi), args array(rsi), nargs|PY_VECTORCALL
                # _ARGUMENTS_OFFSET(rdx = 0x8000...|n), kw names
                # tuple(rcx).  Positional values were stored to the
                # stack array slots / a const tuple before the call.
                vc = self._vectorcall_kwargs(operands, env, ins)
                if vc is not None:
                    result = self._new_pending(vc, stmts)
                    self._after_call(env, result, stmts)
                    return
                if slot is not None:
                    kind, slot_op = slot
                    self.note(f"indirect type-slot call at {ins.addr:#x} "
                              f"classified as {kind}")
                    classification = {"kind": kind, "op": slot_op,
                                      "confidence": "medium",
                                      "evidence": "type slot dispatch"}
                    if kind in _Binary._STATUS_KINDS:
                        # Direct tp_* slot: 0 = success, -1 = error.
                        classification["returns"] = "status_int"
                    result = self._apply_call(kind, classification,
                                              operands, env, stmts,
                                              ins, 0)
                    self._after_call(env, result, stmts)
                    return
                self.unknown(f"indirect call through "
                             f"{op['kind']} at {ins.addr:#x} "
                             f"(unrecognised slot)")
                result = self._new_pending(
                    ("call", ("unknown", "indirect callable"),
                     [o for o in operands
                      if _is_python_expr(self._unwrap(o))], {}), stmts)
                self._after_call(env, result, stmts)
                return
        if target is None:
            self._after_call(env, ("unknown", "call result"))
            return
        operands = self._call_operands(env)
        is_plt = target in self.binary.plt
        if is_plt and self.binary.plt[target] in (
                "memcpy", "memmove", "__memcpy_chk", "__memmove_chk"):
            # Argument-array construction for an inlined vectorcall
            # copies positional values and kw values into an alloca
            # buffer; remember the sources so the call site can
            # recover the argument list from them.
            if len(operands) >= 3:
                self._memcpy_log.append(
                    (operands[0], operands[1], operands[2]))
            self._after_call(env, ("unknown", "plumbing result"))
            return
        if not is_plt and operands and self._unwrap(operands[0]) == ("tstate",):
            operands = operands[1:]
        classification = self.binary.classify(target)
        kind = classification["kind"]
        self.helper_confidences.append(classification["confidence"])
        # Function/class creation: an operand is a code constant.
        code_ops = [o for o in operands
                    if self._unwrap(o)[0] == "code"]
        if code_ops and kind not in ("binop", "inplace", "richcompare",
                                     "getattr", "setattr", "getitem",
                                     "setitem", "list_append"):
            qual = self._unwrap(code_ops[0])[1]
            if qual != self.qualname:
                # Creation of another function/class: the defaults
                # operand follows the code operand in the creation
                # call (impl, name, qualname, code, defaults,
                # kwdefaults, ...).  Record it as proven evidence
                # for reconstruction instead of guessing defaults
                # from constant adjacency.
                pos = operands.index(code_ops[0])
                self._record_creation(qual, operands, pos)
            if kind == "make_function" or self.is_module \
                    or qual != self.qualname:
                stmts.append({
                    "text": f"# function/class definition: {qual} "
                            f"(recovered by reconstruction)",
                    "pending": None, "slot_store": None, "expr": None})
                self.note(f"make-function event for {qual} at "
                          f"{ins.addr:#x} represented as comment")
                if self.is_module:
                    self.unknown(f"definition of {qual} is not "
                                 f"re-emitted in the module body")
                result = ("name", qual.split(".")[-1]) \
                    if _IDENT_RE.match(qual.split(".")[-1]) \
                    else ("unknown", f"function {qual}")
                self._after_call(env, result, stmts)
                return
            # Frame creation with a code object: plumbing.
            self.note(f"frame/setup call at {ins.addr:#x} "
                      f"({classification['evidence']})")
            self._after_call(env, ("unknown", "frame"))
            return
        result = self._apply_call(kind, classification, operands,
                                  env, stmts, ins, target)
        self._after_call(env, result, stmts)

    def _after_call(self, env, result, stmts=None):
        # Wrap fresh call results so NULL-check branches are recognised
        # as exception plumbing and unused results become statements.
        if stmts is not None and isinstance(result, tuple) and result \
                and result[0] not in ("pending", "unknown", "int",
                                      "truthy", "cmp", "status",
                                      "machine") \
                and _is_python_expr(result):
            result = self._new_pending(result, stmts)
        for reg in self.profile.caller_saved:
            if reg != self.profile.ret_reg:
                env.regs.pop(reg, None)
        env.regs[self.profile.ret_reg] = result
        env.last_cmp = None

    def _slot_value(self, env, key, what):
        """Value of a stack slot as an expression, by name when the
        slot is a named local or was promoted to a variable (so a
        pending call stored there is not re-rendered inline)."""
        if key in self.locals_map:
            return ("name", self.locals_map[key])
        if key in self.promoted:
            value = env.slots.get(key)
            if isinstance(value, tuple) and value \
                    and value[0] == "pending":
                if value[1] in self.pending_names:
                    # Slot reused for a value already assigned to
                    # another name; read that name, not the stale
                    # promoted slot name.
                    return ("name", self.pending_names[value[1]])
                # Reading the slot by name is the pending value's
                # use; its slot assignment line represents it.
                self.pending_names[value[1]] = self.promoted[key]
            return ("name", self.promoted[key])
        value = env.slots.get(key, ("unknown", what))
        if value[0] == "pending" and value[1] in self.pending_names:
            return ("name", self.pending_names[value[1]])
        return value

    def _slot_key_of_pointer(self, expr):
        """Stack-slot key of an array-pointer expression, or None.

        Shapes: a slotref, slotref +/- a multiple of 8, and the
        alloca alignment form ``(slotref & -8) + 8``.
        """
        expr = self._unwrap(expr)
        if expr[0] == "slotref":
            return expr[1]
        if expr[0] == "binop" and expr[1] in ("+", "-"):
            left = self._slot_key_of_pointer(expr[2])
            right = self._unwrap(expr[3])
            if left is not None and right[0] == "int" \
                    and right[1] % 8 == 0:
                return left + (right[1] if expr[1] == "+"
                               else -right[1])
            right_key = self._slot_key_of_pointer(expr[3])
            left_int = self._unwrap(expr[2])
            if right_key is not None and left_int[0] == "int" \
                    and expr[1] == "+" and left_int[1] % 8 == 0:
                return right_key + left_int[1]
        if expr[0] == "binop" and expr[1] == "&" \
                and self._unwrap(expr[3]) == ("int", -8):
            return self._slot_key_of_pointer(expr[2])
        return None

    def _array_values(self, env, expr, count=None):
        """Python values of a C argument array, or None.

        The array is a stack slotref (elements in consecutive
        slots), a constant tuple's items, or a tuple/list value.
        With ``count`` exactly that many values are required;
        without it, values are read until the first slot that
        holds no Python value (bounded).
        """
        expr_u = self._unwrap(expr)
        if expr_u[0] == "constitems":
            items = list(expr_u[1])
            if count is not None:
                return items[:count] if len(items) >= count else None
            return items
        if expr_u[0] in ("tuple", "list"):
            items = list(expr_u[1])
            if count is not None:
                return items[:count] if len(items) >= count else None
            return items
        key = self._slot_key_of_pointer(expr)
        if key is None:
            return None
        values = []
        limit = count if count is not None else 32
        for i in range(limit):
            slot = key + 8 * i
            if slot not in env.slots and slot not in self.promoted \
                    and slot not in self.locals_map:
                break
            value = self._slot_value(env, slot, f"array element {i}")
            if not _is_python_expr(self._unwrap(value)):
                break
            values.append(value)
        if count is not None and len(values) != count:
            return None
        return values or None

    def _vectorcall_kwargs(self, operands, env, ins):
        """Recover an inlined vectorcall, or None if not proven.

        Shape: rdi=callable, rsi=args array, rdx=nargs (the
        PY_VECTORCALL_ARGUMENTS_OFFSET high bit only says the
        callable may sit in args[-1]; it does not signal
        keywords), rcx=keyword-names tuple or NULL.  Keyword
        values follow the positional values in the array.
        Argument values come from the array itself or from the
        memcpy sources that filled it (positional first, then kw
        values), validated against the counts; any mismatch
        returns None and the call stays a named unknown.
        """
        if len(operands) < 4:
            return None
        callable_expr = operands[0]
        nargs_expr = self._unwrap(operands[2])
        if nargs_expr[0] != "int":
            return None
        raw = nargs_expr[1] & 0xFFFFFFFFFFFFFFFF
        nargs = raw & 0xFFFFFFFF
        if nargs > 32 or self._unwrap(callable_expr)[0] not in (
                "name", "attr", "item", "call", "pending"):
            return None

        def resolve(expr):
            # A temp/promoted name whose current value is known
            # (e.g. the kw-names tuple was materialised into a
            # register temp before the call, so rcx holds the temp
            # name rather than the tuple itself).  Follow the
            # recorded value; an unknown name stays a name.
            expr = self._unwrap(expr)
            seen = set()
            while expr[0] == "name" and expr[1] not in seen:
                seen.add(expr[1])
                nxt = env.temp_values.get(expr[1])
                if nxt is None:
                    for key, name in self.promoted.items():
                        if name == expr[1] and key in env.slots:
                            nxt = env.slots[key]
                            break
                if nxt is None:
                    break
                expr = self._unwrap(nxt)
            return expr

        # Keywords are proven by the rcx operand itself: a
        # constant tuple of identifier strings, whether it
        # arrives directly or through a register temp, and
        # whether or not the arguments-offset bit is set.
        kw_names = []
        names_expr = resolve(operands[3])
        if names_expr[0] == "tuple" and names_expr[1]:
            kw_names = [_const_str(self._unwrap(x))
                        for x in names_expr[1]]
            if any(n is None or not _IDENT_RE.match(n)
                   for n in kw_names):
                return None
        if nargs == 0 and not kw_names:
            return None

        def values_from(src, count):
            vals = self._array_values(env, src, count)
            if vals is not None:
                return vals
            src = self._unwrap(src)
            if src[0] == "binop" and src[1] == "+" \
                    and self._unwrap(src[3])[0] == "int":
                # &tuple_items[i] computed as tuple_ptr + 24 + 8*i
                base = self._unwrap(src[2])
                if base[0] == "name":
                    # Promoted/materialised temp holding a
                    # tuple/list constant: its slot/temp value
                    # carries the items.
                    if base[1] in env.temp_values:
                        base = self._unwrap(
                            env.temp_values[base[1]])
                    else:
                        for key, name in self.promoted.items():
                            if name == base[1] and key in env.slots:
                                base = self._unwrap(env.slots[key])
                                break
                disp = self._unwrap(src[3])[1]
                if base[0] in ("tuple", "list") and disp >= 24 \
                        and (disp - 24) % 8 == 0:
                    start = (disp - 24) // 8
                    if len(base[1]) >= start + count:
                        return list(base[1][start:start + count])
            return None

        # Direct array pointer (slotref / const items) first.
        # Keyword values sit right after the positional values
        # in the same array, so try the whole span at once.
        args = None
        kw_values = None
        if kw_names:
            total = values_from(operands[1],
                                nargs + len(kw_names))
            if total is not None \
                    and len(total) == nargs + len(kw_names):
                args = total[:nargs]
                kw_values = total[nargs:]
        if args is None:
            args = values_from(operands[1], nargs) if nargs else []
        if args is None or (kw_names and kw_values is None):
            # Fall back to the memcpy sources that filled the
            # alloca array: positional copy, then kw-values copy.
            take = 2 if (nargs and kw_names) else 1
            sources = [src for _dst, src, _len
                       in self._memcpy_log[-take:]]
            # Keep each source in its role: with two copies the
            # first filled the positional part and the second the
            # kw-values part, even when the positional values were
            # already recovered directly from the array pointer
            # (dropping failed sources would shift kw values onto
            # the positional copy).
            per_source = [
                values_from(src, max(nargs, len(kw_names), 1))
                for src in sources]
            pos_vals = per_source[0] if per_source else None
            kw_vals = None
            if kw_names and len(per_source) == take:
                kw_vals = per_source[-1]
            if args is None and pos_vals is not None:
                args = pos_vals[:nargs] \
                    if len(pos_vals) >= nargs else None
            if kw_names and kw_values is None \
                    and kw_vals is not None:
                kw_values = kw_vals[:len(kw_names)] \
                    if len(kw_vals) >= len(kw_names) else None
        if args is None or len(args) != nargs:
            return None
        kwargs = {}
        if kw_names:
            if kw_values is None or len(kw_values) != len(kw_names):
                return None
            kwargs = dict(zip(kw_names, kw_values))
        for e in [callable_expr] + list(args) + list(kwargs.values()):
            self._consume(e)
        self.note(f"inlined vectorcall at {ins.addr:#x} recovered "
                  f"({nargs} positional, kw={kw_names})")
        return ("call", callable_expr, list(args), kwargs)

    def _apply_call(self, kind, classification, operands, env, stmts,
                    ins, target):
        def arg(i, default=None):
            return operands[i] if i < len(operands) else \
                (default if default is not None
                 else ("unknown", f"argument {i}"))

        def consumed(*exprs):
            for e in exprs:
                self._consume(e)

        op = classification.get("op")

        def snapshot(expr):
            # A temp name operand whose current value is a plain
            # load/constant: snapshot it, because the temp may be
            # reassigned before the pending result is consumed
            # (e.g. compare against 0, then load 'zero' into the
            # same register for the select).
            unwrapped = self._unwrap(expr)
            if unwrapped[0] == "name" and unwrapped[1].startswith(
                    "_v_"):
                value = env.temp_values.get(unwrapped[1])
                if value is not None and value[0] in (
                        "const", "attr", "item"):
                    return value
            return expr

        def status_result():
            returns = classification.get("returns") or "status_bool"
            return ("status", "int" if returns == "status_int"
                    else "bool")

        if kind == "noise":
            return ("unknown", "plumbing result")
        if kind == "passthrough":
            # Result-check helper: the value flows through
            # unchanged; do not consume it here, the downstream
            # consumer owns the pending expression.
            return arg(op if isinstance(op, int) else 1)
        if kind == "global_read":
            name = classification.get("name") or "?"
            self.note(f"module variable read {name!r} via accessor "
                      f"({classification['evidence']})")
            return ("name", name)
        if kind == "binop":
            left, right = arg(0), arg(1)
            consumed(left, right)
            return ("binop", op or "+", left, right)
        if kind == "inplace":
            left, right = arg(0), arg(1)
            consumed(right)
            target_expr = self._unwrap(left)
            if target_expr[0] == "slotref":
                target_expr = target_expr[2]
            if target_expr[0] == "name":
                # The slot may be named for the parameter while the
                # live Python variable is a register temp copied from
                # it (countdown: _v_rbx = start, loop reads _v_rbx,
                # inplace updates the slot).  Augment the live name,
                # not the slot's original name, or the loop never
                # observes the update.
                live = env.local_values.get(target_expr[1])
                if isinstance(live, tuple) and live \
                        and live[0] == "name" \
                        and live[1] != target_expr[1]:
                    target_expr = live
                else:
                    # Materialised register temp copied from this
                    # name and read by the loop condition.
                    for _reg, _expr in list(env.regs.items()):
                        _u = self._unwrap(_expr)
                        if _u[0] == "name" \
                                and _u[1].startswith("_v_") \
                                and env.temp_values.get(_u[1]) == \
                                ("name", target_expr[1]):
                            target_expr = _u
                            break
            if target_expr[0] in ("name", "attr", "item"):
                stmts.append({"text": f"{_render(target_expr)} {op} "
                                      f"{_render(right)}",
                              "pending": None, "slot_store": None,
                              "expr": None})
                if target_expr[0] == "name":
                    env.local_values[target_expr[1]] = target_expr
                if classification.get("returns") == "status_bool":
                    # Helper form: bool status, target updated in place
                    # through the pointer argument.
                    return status_result()
                return target_expr
            consumed(left)
            base_op = (op or "+=")[:-1]
            return ("binop", base_op, left, right)
        if kind == "unary":
            value = arg(0)
            consumed(value)
            if op == "not":
                return ("unary", "not", value)
            return ("unary", op or "-", value)
        if kind == "richcompare":
            left, right = snapshot(arg(0)), snapshot(arg(1))
            cmp_op = op
            if cmp_op is None and len(operands) > 2:
                third = self._unwrap(operands[2])
                if third[0] == "int" and 0 <= third[1] < len(_CMP_OPS):
                    cmp_op = _CMP_OPS[third[1]]
            consumed(left, right)
            if cmp_op is None:
                self.unknown(f"rich-compare operator not identified "
                             f"at {ins.addr:#x}")
                cmp_op = "=="
            result = ("cmp", cmp_op, left, right)
            if classification.get("returns") == "enum":
                return result
            # Object result: NULL / NotImplemented checks on it are
            # dispatch plumbing, recognised via the pending wrapper.
            return self._new_pending(result, stmts)
        if kind in ("getattr", "getattr_cstr"):
            obj, name_expr = arg(0), arg(1)
            name = _const_str(self._unwrap(name_expr))
            consumed(obj)
            if name is not None and _IDENT_RE.match(name):
                return ("attr", obj, name)
            consumed(name_expr)
            return ("call", ("name", "getattr"), [obj, name_expr], {})
        if kind in ("setattr", "setattr_cstr"):
            obj, name_expr, value = arg(0), arg(1), arg(2)
            name = _const_str(self._unwrap(name_expr))
            consumed(obj, value)
            if name is not None and _IDENT_RE.match(name):
                text = f"{_render(obj)}.{name} = {_render(value)}"
            else:
                consumed(name_expr)
                text = (f"setattr({_render(obj)}, {_render(name_expr)}, "
                        f"{_render(value)})")
            stmts.append({"text": text, "pending": None,
                          "slot_store": None, "expr": None})
            return status_result()
        if kind == "delattr":
            obj, name_expr = arg(0), arg(1)
            name = _const_str(self._unwrap(name_expr))
            consumed(obj)
            text = f"del {_render(obj)}.{name}" if name \
                else f"delattr({_render(obj)}, {_render(name_expr)})"
            stmts.append({"text": text, "pending": None,
                          "slot_store": None, "expr": None})
            return status_result()
        if kind == "getitem":
            obj, key = arg(0), arg(1)
            consumed(obj, key)
            return ("item", obj, key)
        if kind in ("setitem", "dict_setitem", "dict_setitem_cstr"):
            obj, key, value = arg(0), arg(1), arg(2)
            consumed(value)
            obj_u = self._unwrap(obj)
            key_name = _const_str(self._unwrap(key))
            if obj_u[0] in ("moddict", "module") or \
                    (self.is_module and key_name is not None
                     and obj_u[0] in ("unknown", "addr", "memload")):
                # Module-level assignment through the module dict.
                if key_name is not None and _IDENT_RE.match(key_name):
                    self._assign_local(env, key_name, value, stmts)
                    return status_result()
            consumed(obj, key)
            stmts.append({"text": f"{_render(obj)}[{_render(key)}] = "
                                  f"{_render(value)}",
                          "pending": None, "slot_store": None,
                          "expr": None})
            return status_result()
        if kind == "delitem":
            obj, key = arg(0), arg(1)
            consumed(obj, key)
            stmts.append({"text": f"del {_render(obj)}[{_render(key)}]",
                          "pending": None, "slot_store": None,
                          "expr": None})
            return status_result()
        if kind == "list_append":
            lst, value = arg(0), arg(1)
            if self._unwrap(lst)[0] in ("unknown", "memload",
                                         "machine", "status",
                                         "global") \
                    or self._unwrap(lst) == ("const", None) \
                    or (self._unwrap(lst)[0] == "name"
                        and self._unwrap(lst)[1]
                        in _BUILTIN_TYPE_NAMES):
                # Append through an unidentified list with a constant
                # payload is traceback construction in compiled code;
                # a user append's list is a named/attributed value.
                if self._unwrap(value)[0] in ("const", "int",
                                               "unknown"):
                    self.note("traceback list append suppressed "
                              "(unidentified list, constant payload)")
                    return status_result()
            consumed(lst, value)
            lst_text = _render(lst, 16)
            if self._unwrap(lst)[0] == "int":
                lst_text = f"({lst_text})"
            stmts.append({"text": f"{lst_text}.append("
                                  f"{_render(value)})",
                          "pending": None, "slot_store": None,
                          "expr": None})
            return status_result()
        if kind == "set_add":
            s, value = arg(0), arg(1)
            consumed(s, value)
            stmts.append({"text": f"{_render(s)}.add({_render(value)})",
                          "pending": None, "slot_store": None,
                          "expr": None})
            return status_result()
        if kind == "getiter":
            value = arg(0)
            consumed(value)
            return ("call", ("name", "iter"), [value], {})
        if kind == "iter_next":
            value = arg(0)
            consumed(value)
            return ("call", ("name", "next"), [value], {})
        if kind == "range_call":
            arity = op if isinstance(op, int) else 1
            args = list(operands[:arity])
            consumed(*args)
            return ("call", ("name", "range"), args, {})
        if kind == "long_digit_add":
            # (digits_ptr = value+24, size, addend_digits_ptr, sign)
            ptr = self._unwrap(arg(0))
            base = None
            if ptr[0] == "binop" and ptr[1] == "+":
                base = self._unwrap(ptr[2])
            addend = ("const", 1)
            third = self._unwrap(arg(2))
            if third[0] == "slotref":
                slot_val = env.slots.get(third[1])
                if slot_val is not None and self._unwrap(
                        slot_val)[0] == "int":
                    addend = ("const", self._unwrap(slot_val)[1])
            if base is not None and _is_python_expr(base):
                consumed(base)
                return ("binop", "+", base, addend)
            self.unknown(f"long digit add base not recovered "
                         f"at {ins.addr:#x}")
            return ("unknown", "long digit add result")
        if kind == "isinstance_call":
            value, types = arg(0), arg(1)
            consumed(value, types)
            return ("call", ("name", "isinstance"),
                    [value, types], {})
        if kind == "abs":
            value = arg(0)
            consumed(value)
            return ("abs", value)
        if kind == "contains":
            obj, key = arg(0), arg(1)
            consumed(obj, key)
            return ("contains", obj, key)
        if kind == "hash":
            value = arg(0)
            consumed(value)
            return ("call", ("name", "hash"), [value], {})
        if kind == "call_slot":
            # tp_call(obj, args_tuple, kwargs)
            return self._apply_generic_call("call_obj", operands, env,
                                            stmts, ins)
        if kind == "len":
            value = arg(0)
            consumed(value)
            return ("call", ("name", "len"), [value], {})
        if kind in ("str", "repr", "int_of", "float_of", "type_of",
                    "list_of", "tuple_of"):
            value = arg(0)
            consumed(value)
            fn = {"str": "str", "repr": "repr", "int_of": "int",
                  "float_of": "float", "type_of": "type",
                  "list_of": "list", "tuple_of": "tuple"}[kind]
            return ("call", ("name", fn), [value], {})
        if kind == "truthy":
            value = arg(0)
            consumed(value)
            return ("truthy", value)
        if kind == "format_op":
            left, right = arg(0), arg(1)
            consumed(left, right)
            return ("binop", "%", left, right)
        if kind == "join":
            sep, parts = arg(0), arg(1)
            consumed(sep, parts)
            return ("call", ("attr", sep, "join"), [parts], {})
        if kind == "isinstance":
            obj, cls = arg(0), arg(1)
            consumed(obj, cls)
            return ("call", ("name", "isinstance"), [obj, cls], {})
        if kind == "issubclass":
            obj, cls = arg(0), arg(1)
            consumed(obj, cls)
            return ("call", ("name", "issubclass"), [obj, cls], {})
        if kind in ("hasattr", "hasattr_cstr"):
            obj, name_expr = arg(0), arg(1)
            consumed(obj, name_expr)
            return ("call", ("name", "hasattr"), [obj, name_expr], {})
        if kind in ("list_new", "tuple_new"):
            size_expr = self._unwrap(arg(0))
            size = size_expr[1] if size_expr[0] == "int" else None
            if size is not None and 0 <= size <= 1024:
                return ("builder", "list" if kind == "list_new"
                        else "tuple", [None] * size)
            return ("list", []) if kind == "list_new" else ("tuple", [])
        if kind == "dict_new":
            return ("dict", [])
        if kind == "dict_copy":
            value = arg(0)
            consumed(value)
            return value
        if kind in ("set_new", "frozenset_new"):
            value = arg(0)
            if self._unwrap(value)[0] in ("set", "list", "tuple"):
                consumed(value)
                return value if kind == "set_new" else \
                    ("call", ("name", "frozenset"), [value], {})
            if self._unwrap(value) == ("const", None) \
                    or self._unwrap(value) == ("int", 0):
                return ("set", [])
            consumed(value)
            return ("call", ("name", "set" if kind == "set_new"
                             else "frozenset"), [value], {})
        if kind in ("list_build", "tuple_build"):
            elems = [o for o in operands
                     if _is_python_expr(self._unwrap(o))]
            consumed(*elems)
            return ("list" if kind == "list_build" else "tuple", elems)
        if kind in ("import_cstr", "import_obj", "import_level"):
            name_expr = arg(0)
            name = _const_str(self._unwrap(name_expr))
            fromlist = ()
            if kind == "import_level" and len(operands) > 3:
                fl = self._unwrap(operands[3])
                if fl[0] == "tuple":
                    names = [_const_str(self._unwrap(x)) for x in fl[1]]
                    if all(n is not None for n in names):
                        fromlist = tuple(names)
            if name is None:
                self.unknown(f"import name not a constant at "
                             f"{ins.addr:#x}")
                return ("unknown", "imported module")
            self.note(f"import of {name!r} at {ins.addr:#x}")
            return ("import", name, fromlist)
        if kind in ("raise", "raise_cstr"):
            exc = arg(0)
            consumed(exc)
            stmts.append({"text": f"raise {_render(exc)}",
                          "pending": None, "slot_store": None,
                          "expr": None})
            return ("unknown", "raise result")
        if kind == "print":
            if isinstance(op, int):
                # Single/two-arg print helper: exactly op values,
                # the remaining registers are caller leftovers.
                values = list(operands[:op])
            else:
                values = [o for o in operands
                          if _is_python_expr(self._unwrap(o))]
            # PRINT1(tstate, values_array, count): array pointer is a
            # slotref; its elements were stored to consecutive slots.
            if operands and len(operands) > 1 \
                    and self._unwrap(operands[1])[0] == "int" \
                    and self._slot_key_of_pointer(operands[0]) \
                    is not None:
                count = self._unwrap(operands[1])[1]
                array = self._array_values(
                    env, operands[0], min(count, 32))
                if array is not None:
                    values = array
            consumed(*values)
            values = [("name", self.pending_names[v[1]])
                      if isinstance(v, tuple) and v
                      and v[0] == "pending"
                      and v[1] in self.pending_names else v
                      for v in values]
            stmts.append({"text": "print("
                                  + ", ".join(_render(v) for v in values)
                                  + ")",
                          "pending": None, "slot_store": None,
                          "expr": None})
            return status_result()
        if kind == "call_method":
            obj, name_expr = arg(0), arg(1)
            name = _const_str(self._unwrap(name_expr))
            rest = [o for o in operands[2:]
                    if _is_python_expr(self._unwrap(o))]
            # A trailing const tuple is the argument tuple in some
            # layouts; a single value is a single argument.
            if len(rest) == 1 and self._unwrap(rest[0])[0] == "tuple" \
                    and self._unwrap(name_expr) is not None \
                    and len(operands) > 3:
                rest = list(self._unwrap(rest[0])[1])
            consumed(obj, *rest)
            if name is not None and _IDENT_RE.match(name):
                func = ("attr", obj, name)
            else:
                consumed(name_expr)
                func = ("call", ("name", "getattr"), [obj, name_expr], {})
            return self._new_pending(("call", func, rest, {}), stmts)
        if kind in ("call_obj", "call_objargs", "call_method_objargs",
                    "call_format"):
            return self._apply_generic_call(kind, operands, env, stmts,
                                            ins)
        if kind == "global_read_name":
            name = _const_str(self._unwrap(arg(0)))
            if name is not None and _IDENT_RE.match(name):
                self.note(f"module variable read {name!r} by name "
                          f"argument ({classification['evidence']})")
                return ("name", name)
            self.unknown(f"global lookup name not constant at "
                         f"{ins.addr:#x}")
            return ("unknown", "global lookup")
        if kind == "dict_get_name":
            obj, name_expr = arg(0), arg(1)
            name = _const_str(self._unwrap(name_expr))
            if name is not None and _IDENT_RE.match(name) \
                    and self._unwrap(obj)[0] in (
                        "unknown", "memload", "machine", "moddict",
                        "module"):
                self.note(f"module variable read {name!r} from "
                          f"module dict ({classification['evidence']})")
                return ("name", name)
            consumed(obj, name_expr)
            return ("item", obj, name_expr)
        if kind == "dict_set_name":
            obj, name_expr, value = arg(0), arg(1), arg(2)
            name = _const_str(self._unwrap(name_expr))
            consumed(value)
            if name is not None and _IDENT_RE.match(name) \
                    and self._unwrap(obj)[0] in (
                        "unknown", "memload", "machine", "moddict",
                        "module"):
                self.note(f"module variable assignment {name!r} "
                          f"({classification['evidence']})")
                self._assign_local(env, name, value, stmts)
                return status_result()
            consumed(obj, name_expr)
            stmts.append({"text": f"{_render(obj)}[{_render(name_expr)}]"
                                  f" = {_render(value)}",
                          "pending": None, "slot_store": None,
                          "expr": None})
            return status_result()
        if kind == "format_value":
            value, spec = snapshot(arg(0)), snapshot(arg(1))
            consumed(value, spec)
            return ("format", value, spec)
        if kind == "call_generic":
            callable_expr = arg(0)
            args, kwargs = self._args_from_rest(operands[1:], env, ins)
            for e in [callable_expr] + args + list(kwargs.values()):
                self._consume(e)
            if self._unwrap(callable_expr)[0] in (
                    "unknown", "memload", "machine", "addr", "int"):
                self.unknown(f"callable not identified at "
                             f"{ins.addr:#x} (call helper)")
                callable_expr = ("unknown", "callable")
            return self._new_pending(
                ("call", callable_expr, args, kwargs), stmts)
        if kind == "call_method_generic":
            obj, name_expr = arg(0), arg(1)
            name = _const_str(self._unwrap(name_expr))
            args, kwargs = self._args_from_rest(operands[2:], env, ins)
            consumed(obj, *args, *kwargs.values())
            if name is not None and _IDENT_RE.match(name):
                func = ("attr", obj, name)
            else:
                consumed(name_expr)
                self.unknown(f"method name not constant at "
                             f"{ins.addr:#x}")
                func = ("call", ("name", "getattr"), [obj, name_expr],
                        {})
            return self._new_pending(("call", func, args, kwargs),
                                     stmts)
        if kind == "make_function":
            strings = [_const_str(self._unwrap(o)) for o in operands]
            for i in range(len(strings) - 1):
                name_s, qual_s = strings[i], strings[i + 1]
                if name_s and qual_s and qual_s != self.qualname \
                        and qual_s.split(".")[-1] == name_s:
                    self._record_creation(qual_s, operands, i + 2)
                    return ("name", name_s) \
                        if _IDENT_RE.match(name_s) \
                        else ("unknown", f"function {qual_s}")
            self.unknown(f"make-function helper at {ins.addr:#x} "
                         f"without a code constant operand")
            return ("unknown", "created function")
        # Unknown helper.  Function creation whose code operand
        # was not recovered still carries the (name, qualname)
        # constant pair; when the qualname matches a code record
        # in this module, the result is that function object.
        strings = [_const_str(self._unwrap(o)) for o in operands]
        for i in range(len(strings) - 1):
            name_s, qual_s = strings[i], strings[i + 1]
            if name_s and self._unwrap(operands[i + 1]) == \
                    ("name", name_s):
                # (name, qualname-as-global, defaults, doc) shape:
                # the qualname constant was read back as a global
                # of the same name.  Resolve via code records.
                records = [rec for rec in self.consts
                           if getattr(rec, "name", None) == name_s
                           and getattr(rec, "qualname", None)
                           != self.qualname]
                if len(records) == 1:
                    qual_s = records[0].qualname
                    self._record_creation(qual_s, operands, i + 2)
                    self.note(f"function creation for {qual_s} at "
                              f"{ins.addr:#x} (name constant + "
                              f"qualname global match a code "
                              f"record)")
                    return ("name", name_s)
            if name_s and qual_s and qual_s != self.qualname \
                    and qual_s.split(".")[-1] == name_s \
                    and any(getattr(rec, "qualname", None) == qual_s
                            for rec in self.consts):
                # Defaults follow the code operand, which follows
                # the qualname: operands[i+2] is code, i+3 defaults.
                self._record_creation(qual_s, operands, i + 2)
                self.note(f"function creation for {qual_s} at "
                          f"{ins.addr:#x} (name/qualname constants "
                          f"match a code record; "
                          f"{classification['evidence']})")
                return ("name", name_s) \
                    if _IDENT_RE.match(name_s) \
                    else ("unknown", f"function {qual_s}")
        python_args = [o for o in operands
                       if _is_python_expr(self._unwrap(o))]
        if not python_args:
            # No Python-object arguments: setup/plumbing by shape.
            self.note(f"setup/plumbing call at {ins.addr:#x} "
                      f"({classification['evidence']})")
            return ("unknown", "plumbing result")
        self.unknown(f"unknown helper {target:#x} at {ins.addr:#x}: "
                     f"{classification['evidence']}")
        consumed(*python_args)
        return self._new_pending(
            ("call", ("unknown", f"helper {target:#x}"),
             python_args, {}), stmts)

    def _args_from_rest(self, rest, env, ins):
        """Positional/keyword args from a call helper's operand shape.

        Shapes: () no args; (value,) single arg; (const_tuple,) args
        tuple; (slotref,) C array of values on the stack;
        (args_tuple, kwargs_dict); (a, b) two args.  Trailing
        machine padding is dropped.
        """
        rest = list(rest)
        while rest and len(rest) > 1 and (
                self._unwrap(rest[-1])[0] in (
                    "unknown", "machine", "memload", "addr")
                or (self._unwrap(rest[-1])[0] == "binop"
                    and _expr_has_unknown(rest[-1]))):
            # Trailing machine padding (entries-pointer arithmetic
            # and the like) is not a Python argument.
            rest = rest[:-1]
        if not rest:
            return [], {}
        # Keyword-split / vectorcall helper shapes (after the
        # callable): the last operand is a constant tuple of
        # keyword names.  Variants:
        #   (args_array, kw_names)            values = pos + kw
        #   (args_array, kw_values, kw_names)
        #   (pos_tuple, kw_values, kw_names)
        #   (kw_values, kw_names)             no positional args
        #   (kw_names,)                       array not recovered
        # The kw-names tuple must never be read as positional args.
        last = self._unwrap(rest[-1])
        # A lone tuple operand is the positional-args tuple
        # (``MessageCatalog("ar")``), never a kw-names tuple:
        # kw-split shapes always carry a values operand before it.
        if len(rest) >= 2 and last[0] == "tuple" and last[1] and all(
                (_const_str(self._unwrap(e)) is not None
                 and _IDENT_RE.match(_const_str(self._unwrap(e))))
                for e in last[1]):
            kw_names = [_const_str(self._unwrap(e)) for e in last[1]]
            head = rest[:-1]
            if len(head) == 1:
                values = self._array_values(env, head[0])
                if values is not None \
                        and len(values) >= len(kw_names):
                    pos = values[:len(values) - len(kw_names)]
                    kw_values = values[len(values) - len(kw_names):]
                    return pos, dict(zip(kw_names, kw_values))
                # A single positional tuple plus lost kw values.
                head_u = self._unwrap(head[0])
                if head_u[0] in ("tuple", "builder"):
                    elems = head_u[1] if head_u[0] == "tuple" \
                        else [e for e in head_u[2] if e is not None]
                    self.unknown(
                        f"keyword values not recovered at "
                        f"{ins.addr:#x} (kw={kw_names})")
                    return list(elems), {
                        name: ("unknown", f"keyword {name}")
                        for name in kw_names}
            elif len(head) >= 2:
                pos_values = self._array_values(env, head[0])
                if pos_values is None:
                    head_u = self._unwrap(head[0])
                    if head_u[0] in ("tuple", "builder"):
                        pos_values = list(head_u[1]) \
                            if head_u[0] == "tuple" else [
                                e for e in head_u[2] if e is not None]
                kw_values = self._array_values(
                    env, head[1], len(kw_names))
                if pos_values is not None and kw_values is not None:
                    return pos_values, dict(zip(kw_names, kw_values))
            self.unknown(f"keyword argument values not recovered at "
                         f"{ins.addr:#x} (kw={kw_names})")
            return [], {name: ("unknown", f"keyword {name}")
                        for name in kw_names}
        first = self._unwrap(rest[0])
        if self._slot_key_of_pointer(rest[0]) is not None:
            args = self._array_values(env, rest[0]) or []
            if not args:
                self.unknown(f"call argument array at {ins.addr:#x} "
                             f"has no recovered elements")
            return args, {}
        if first[0] == "tuple" and len(rest) == 1:
            # A constant tuple operand is the positional-args tuple;
            # a tuple containing runtime values is a single argument.
            if all(self._unwrap(e)[0] == "const" for e in first[1]):
                return list(first[1]), {}
            return [rest[0]], {}
        if first[0] in ("tuple", "builder") and len(rest) >= 2:
            elems = first[1] if first[0] == "tuple" else first[2]
            args = [e for e in elems if e is not None]
            kwargs = {}
            second = self._unwrap(rest[1])
            if second[0] == "dict":
                for k, v in second[1]:
                    kname = _const_str(self._unwrap(k))
                    if kname is not None and _IDENT_RE.match(kname):
                        kwargs[kname] = v
            return args, kwargs
        args = [o for o in rest
                if _is_python_expr(self._unwrap(o))]
        return args, {}

    def _apply_generic_call(self, kind, operands, env, stmts, ins):
        if not operands:
            return ("unknown", "call result")
        callable_expr = operands[0]
        rest = operands[1:]
        # Drop trailing NULL / unknown padding.
        while rest and self._unwrap(rest[-1])[0] in ("unknown", "int") \
                and self._unwrap(rest[-1]) != ("int", 0):
            rest = rest[:-1]
        while rest and self._unwrap(rest[-1]) == ("int", 0):
            rest = rest[:-1]
        args = []
        kwargs = {}
        if kind == "call_objargs":
            args = [o for o in rest
                    if _is_python_expr(self._unwrap(o))]
        elif kind == "call_method_objargs":
            # (obj, name, args..., NULL)
            obj = callable_expr
            name = _const_str(self._unwrap(rest[0])) if rest else None
            args = [o for o in rest[1:]
                    if _is_python_expr(self._unwrap(o))]
            if name is not None and _IDENT_RE.match(name):
                callable_expr = ("attr", obj, name)
            else:
                self.unknown(f"method name not constant at {ins.addr:#x}")
                callable_expr = ("unknown", "method")
        else:
            # call_obj layouts seen in compiled code:
            #   (callable)                       no args
            #   (callable, arg)                  single arg
            #   (callable, const_tuple)          positional tuple
            #   (callable, args_tuple, kwargs)   PyObject_Call
            #   (callable, tuple, kw_names...)   kw-split helpers
            python_rest = [o for o in rest
                           if _is_python_expr(self._unwrap(o))]
            if len(python_rest) == 1:
                only = self._unwrap(python_rest[0])
                if only[0] == "tuple" and len(rest) >= 1 \
                        and self._looks_like_arg_tuple(only):
                    args = list(only[1])
                else:
                    args = python_rest
            elif len(python_rest) >= 2:
                first = self._unwrap(python_rest[0])
                second = self._unwrap(python_rest[1])
                if first[0] == "tuple" and (
                        self._looks_like_arg_tuple(first)
                        or second[0] in ("dict", "tuple")):
                    args = list(first[1])
                    if second[0] == "dict":
                        for k, v in second[1]:
                            kname = _const_str(self._unwrap(k))
                            if kname is not None:
                                kwargs[kname] = v
                    elif second[0] == "tuple":
                        # kw-split: (callable, args, kw_values, kw_names)
                        names = [_const_str(self._unwrap(x))
                                 for x in second[1]]
                        values = []
                        if len(python_rest) > 2:
                            third = self._unwrap(python_rest[2])
                            if third[0] == "tuple":
                                values = list(third[1])
                        for kname, v in zip(names, values):
                            if kname is not None:
                                kwargs[kname] = v
                        if names and not values:
                            self.unknown(
                                f"keyword values not recovered at "
                                f"{ins.addr:#x}")
                else:
                    args = python_rest
        for e in [callable_expr] + args + list(kwargs.values()):
            self._consume(e)
        if self._unwrap(callable_expr)[0] in ("unknown", "memload",
                                               "addr", "int"):
            self.unknown(f"callable not identified at {ins.addr:#x} "
                         f"({classification_evidence(ins)})")
        return self._new_pending(("call", callable_expr, args, kwargs), stmts)

    def _looks_like_arg_tuple(self, tuple_expr) -> bool:
        # A const tuple of literals passed as the sole operand is the
        # positional-args tuple in CALL_FUNCTION_WITH_POS_ARGS*; a
        # tuple containing names/calls is a real tuple argument.
        return all(self._unwrap(e)[0] == "const" for e in tuple_expr[1])

    # -- finalize --------------------------------------------------------
    def _execute_handler(self, start_addr, limit_addr=None,
                         exclude_returns=()):
        """Execute a handler region in isolation; return its
        return-statement lines (with temp assignments they use)
        or None.  State polluted by the isolated run is rolled
        back; the handler is proven by the PyExc match, and its
        body must render without unknown placeholders."""
        saved = (list(self.unknowns), list(self.evidence),
                 dict(self.pending), dict(self.pending_names),
                 dict(self.blocks), list(self.iter_loops),
                 set(self._cmp_names), set(self._notimpl_names))
        env = _Env()
        env.regs = {reg_name: (tag,) if tag != "function"
                    else ("unknown", "self")
                    for reg_name, tag in self.profile.entry_regs}
        env.slots = {key: (tag,)
                     for key, tag in self.profile.entry_slots}
        for i in range(min(self.arg_count, len(self.arg_names))):
            env.local_values[self.arg_names[i]] = \
                ("name", self.arg_names[i])
        for key, name in self.locals_map.items():
            env.slots[key] = ("name", name)
        env.rsp_delta = getattr(self, "_frame_rsp_delta", 0)
        env.rbp_offset = getattr(self, "_frame_rbp_offset", None)
        # Seed from the environment at the pruned branch that
        # enters the handler region (return-value register and
        # locals are already set there).
        candidates = [addr for addr in self._skipped_envs
                      if addr <= start_addr
                      and start_addr - addr < 0x1000]
        if candidates:
            entry = max(candidates)
            seed = self._skipped_envs[entry].copy()
            if self.profile.entry_regs:
                seed.regs.setdefault(self.profile.entry_regs[0][0],
                                     ("tstate",))
            env = seed
            start_addr = entry
        ready = [(start_addr, env)]
        queued = {start_addr}
        done = set()
        order = []
        steps = 0
        while ready and steps < 250:
            addr, block_env = ready.pop(0)
            if addr in done or addr not in self.block_insns:
                continue
            done.add(addr)
            steps += 1
            order.append(addr)
            for succ_addr, succ_env in self._exec_block(
                    addr, block_env):
                if succ_addr in self.block_insns \
                        and succ_addr not in done \
                        and succ_addr not in queued:
                    queued.add(succ_addr)
                    ready.append((succ_addr, succ_env))
        lines = []
        line_addrs = []
        for addr in order:
            for entry in self.blocks.get(addr, {}).get("stmts", []):
                if entry["text"] is not None:
                    lines.append(entry["text"])
                    line_addrs.append(addr)
                elif entry.get("slot_store") is not None \
                        and entry["slot_store"] in self.promoted:
                    lines.append(
                        f"{self.promoted[entry['slot_store']]} = "
                        f"{_render(entry['expr'])}")
                    line_addrs.append(addr)
        (self.unknowns, self.evidence, self.pending,
         self.pending_names, self.blocks, self.iter_loops,
         self._cmp_names, self._notimpl_names) = saved
        returns = [(addr, line) for addr, line
                   in zip(line_addrs, lines)
                   if line.strip().startswith("return")
                   and "__nuitka_unknown__" not in line
                   and "exception exit" not in line]
        if not returns:
            return None
        if limit_addr is not None:
            # Chained handlers: this handler's body is the
            # earliest return block at/after its match; later
            # returns belong to chained handlers.
            returns = sorted(returns)
        if exclude_returns:
            fresh = [r for r in returns
                     if r[1] not in exclude_returns]
            if fresh:
                returns = fresh
        ret = returns[0][1]
        # Inline a temp assigned once and used only in the return.
        for line in lines:
            m = re.match(r"^(_v_\w+|_tmp_\d+)\s*=(?!=)\s*(.+)$",
                         line.strip())
            if m and ret.strip() == f"return {m.group(1)}":
                ret = f"return {m.group(2)}"
                lines = [ret]
                break
        # Keep temp assignments the return value depends on.
        needed = set(re.findall(r"\b(_v_\w+|_tmp_\d+)\b", ret))
        body = []
        for line in lines:
            if line == ret:
                break
            m = re.match(r"^([A-Za-z_]\w*)\s*=(?!=)", line.strip())
            if m and m.group(1) in needed \
                    and "__nuitka_unknown__" not in line:
                body.append(line)
        return body + [ret]

    def _detect_except_handler(self):
        """[(exc_name, handler_lines or None)] if proven.

        A handler matches the current exception type against a
        PyExc_* object loaded from the GOT.  Its body is recovered
        by executing the handler region in isolation (or a plain
        constant-return path search); otherwise the handler is
        named as an unknown instead of being dropped, so a body
        missing its except clause never reads as full.
        """
        # A handler matches the current exception type against a
        # PyExc_* object: the inlined match dereferences the GOT
        # slot and tests tp_flags for BASE_EXC_SUBCLASS
        # (0x4000000) before walking the MRO.  Merely loading
        # PyExc_* to raise it has no such test nearby.
        all_insns = [ins for addr in sorted(self.block_insns)
                     for ins in self.block_insns[addr]]
        flag_tests = [ins.addr for ins in all_insns
                      if ins.mnemonic == "test"
                      and len(ins.operands) == 2
                      and ins.operands[1]["kind"] == "imm"
                      and ins.operands[1]["value"] & 0x4000000]
        handlers = []
        proven_exc = set()
        seen_exc = set()
        for addr in sorted(self.block_insns):
            insns = self.block_insns[addr]
            for i, ins in enumerate(insns):
                if ins.mnemonic != "mov" or len(ins.operands) != 2 \
                        or ins.operands[0]["kind"] != "reg" \
                        or ins.operands[1]["kind"] != "mem" \
                        or ins.operands[1].get("rip_target") is None:
                    continue
                symbol = self.binary.got_symbols.get(
                    ins.operands[1]["rip_target"], "")
                if not symbol.startswith("PyExc_"):
                    continue
                exc = symbol[6:]
                if not _IDENT_RE.match(exc):
                    continue
                flag_proven = any(0 <= t - ins.addr <= 0x80
                                  for t in flag_tests)
                if flag_proven or (
                        handlers and exc not in seen_exc
                        and 0 < addr - handlers[-1][1][0] <= 0x120):
                    if flag_proven:
                        proven_exc.add(exc)
                    if exc not in seen_exc:
                        seen_exc.add(exc)
                        handlers.append((exc, [addr]))
                    else:
                        for h_exc, h_blocks in handlers:
                            if h_exc == exc and addr not in h_blocks:
                                h_blocks.append(addr)
        if not handlers:
            return None
        results = []
        claimed = set()
        for i, (exc, blocks) in enumerate(handlers):
            limit = handlers[i + 1][1][0] \
                if i + 1 < len(handlers) else None
            lines = self._execute_handler(
                blocks[0], limit_addr=limit,
                exclude_returns=claimed)
            if lines:
                claimed.update(
                    line for line in lines
                    if line.strip().startswith("return"))
            # A chained (non-flag-proven) PyExc load whose body
            # does not execute to a return is cleanup plumbing,
            # not a handler.
            if lines is not None or exc in proven_exc:
                results.append((exc, lines))
        if all(lines is not None for _exc, lines in results):
            return results
        if len(handlers) > 1:
            return results
        exc_name, handler_blocks = handlers[0]
        # Reachable blocks from the match block(s).
        seen = set()
        stack = list(handler_blocks)
        while stack:
            addr = stack.pop()
            if addr in seen or addr not in self.block_insns:
                continue
            seen.add(addr)
            for ins in self.block_insns[addr]:
                if ins.mnemonic.startswith("j") and ins.operands \
                        and ins.operands[0]["kind"] == "imm":
                    stack.append(ins.operands[0]["value"])
            # fallthrough to the physically next block
            greater = [a for a in self.block_insns if a > addr]
            if greater:
                stack.append(min(greater))
        handler_return = None
        # Path search from the match block: the handler's constant
        # return value travels in a callee-saved register through
        # the frame-exit block, so track constants per path.
        stack = [(addr, {}) for addr in handler_blocks]
        visited = set()
        states = 0
        while stack and handler_return is None and states < 600:
            addr, const_regs = stack.pop()
            if addr not in self.block_insns:
                continue
            key = (addr, tuple(sorted(const_regs.items())))
            if key in visited:
                continue
            visited.add(key)
            states += 1
            const_regs = dict(const_regs)
            successors = []
            for ins in self.block_insns[addr]:
                if ins.mnemonic == "call":
                    for reg in list(const_regs):
                        if reg in self.profile.caller_saved:
                            del const_regs[reg]
                    continue
                if ins.mnemonic.startswith("j") and ins.operands \
                        and ins.operands[0]["kind"] == "imm":
                    successors.append(ins.operands[0]["value"])
                if ins.mnemonic == "mov" and len(ins.operands) == 2 \
                        and ins.operands[0]["kind"] == "reg":
                    dst = _canon_reg(ins.operands[0]["name"])
                    src = ins.operands[1]
                    value = None
                    if src["kind"] == "mem" \
                            and src.get("rip_target") is not None:
                        symbol = self.binary.got_symbols.get(
                            src["rip_target"], "")
                        expr = _got_symbol_expr(symbol)
                        if expr is not None:
                            value = _render(expr)
                        else:
                            const = self.binary.const_at(
                                src["rip_target"])
                            if const is not None and isinstance(
                                    const[1], (str, int, float,
                                               bool, type(None))):
                                value = _render(("const", const[1]))
                    elif src["kind"] == "reg":
                        value = const_regs.get(
                            _canon_reg(src["name"]))
                    elif src["kind"] == "mem" and src.get("base") \
                            and not src.get("index") \
                            and src.get("disp", 0) == 0:
                        # Dereference of a GOT pointer register
                        # keeps the constant identity.
                        value = const_regs.get(
                            _canon_reg(src["base"]))
                    if value is not None:
                        const_regs[dst] = value
                    elif dst in const_regs:
                        del const_regs[dst]
                if ins.mnemonic == "ret" \
                        and self.profile.ret_reg in const_regs:
                    handler_return = const_regs[self.profile.ret_reg]
            greater = [a for a in self.block_insns if a > addr]
            if greater and not any(
                    ins.mnemonic in ("ret", "jmp")
                    for ins in self.block_insns[addr]):
                successors.append(min(greater))
            for succ in successors:
                stack.append((succ, const_regs))
        if handler_return is not None:
            return [(exc_name, [f"return {handler_return}"])]
        return [(exc_name, None)]

    def _finalize(self, base_addr):
        # Promote slots loaded cross-block: handled during execution
        # only via recorded stores; do a final pass for slots whose
        # stores span multiple blocks and whose value is used.
        self._promote_multiblock_slots()
        machine_names = self._machine_promoted_names()
        # A pending expression stored into a promoted slot is used
        # by that slot's assignment line; mark it consumed up front
        # so it is not also emitted as a bare statement.
        for block in self.blocks.values():
            for entry in block["stmts"]:
                if entry.get("slot_store") is not None \
                        and entry["slot_store"] in self.promoted \
                        and self.promoted[entry["slot_store"]] \
                        not in machine_names:
                    self._consume(entry["expr"])
        blocks_out = []
        for addr in sorted(self.blocks):
            block = self.blocks[addr]
            lines = []
            for entry in block["stmts"]:
                if entry["text"] is not None:
                    lines.append(entry["text"])
                elif entry.get("pending") is not None:
                    pid = entry["pending"]
                    expr = self.pending[pid]["expr"]
                    # A discarded pure value (global read, constant)
                    # is not a statement; a discarded call/binop is.
                    if not self.pending[pid]["consumed"] \
                            and self._unwrap(expr)[0] not in (
                                "name", "const", "global", "code",
                                "tstate", "pars", "moddict", "module"):
                        lines.append(_render(expr))
                elif entry.get("slot_store") is not None:
                    key = entry["slot_store"]
                    if key in self.promoted \
                            and self.promoted[key].startswith("_tmp_") \
                            and isinstance(entry["expr"], tuple) \
                            and entry["expr"] \
                            and entry["expr"][0] == "pending" \
                            and self.pending_names.get(
                                entry["expr"][1]) \
                            not in (None, self.promoted[key]):
                        # Same pending value already assigned to a
                        # materialised register name; this slot copy
                        # is not a second statement.
                        self._consume(entry["expr"])
                        continue
                    if key in self.promoted \
                            and self.promoted[key] not in machine_names:
                        # The assignment below is the pending
                        # expression's use; do not also emit it as a
                        # bare statement in its origin block.
                        self._consume(entry["expr"])
                        line = (f"{self.promoted[key]} = "
                                f"{_render(entry['expr'])}")
                        lines.append(line)
                        if isinstance(entry["expr"], tuple) \
                                and entry["expr"] \
                                and entry["expr"][0] == "pending":
                            self._line_pids[(addr, line)] = \
                                entry["expr"][1]
            if machine_names:
                # A promoted slot that only ever held machine values
                # (frame pointer, canary, exception state) is not a
                # Python variable: its assignment is plumbing, and a
                # semantic use of it stays a named unknown.
                cleaned = []
                for line in lines:
                    if any(re.match(re.escape(name) + r"\s*=",
                                    line) for name in machine_names):
                        continue
                    for name in machine_names:
                        line = re.sub(
                            r"\b" + re.escape(name) + r"\b",
                            "__nuitka_unknown__('machine stack value')",
                            line)
                    cleaned.append(line)
                lines = cleaned
            terminator = dict(block["terminator"])
            if machine_names and terminator.get("cond"):
                cond = terminator["cond"]
                for name in machine_names:
                    cond = re.sub(
                        r"\b" + re.escape(name) + r"\b",
                        "__nuitka_unknown__('machine stack value')", cond)
                terminator["cond"] = cond
            blocks_out.append({"addr": addr, "stmts": lines,
                               "terminator": terminator})
        # Pending call statements that were never placed: they were
        # created as expressions; if unconsumed and not in any block
        # placeholder, they are dead stores -- note, don't emit.
        blocks_out = self._apply_iterator_loops(blocks_out)
        blocks_out = self._prune_unreachable(blocks_out, base_addr)
        blocks_out = self._inline_return_joins(blocks_out, base_addr)
        blocks_out = self._collapse_empty_blocks(blocks_out, base_addr)
        blocks_out = self._drop_dead_assignments(blocks_out)
        blocks_out = self._order_blocks(blocks_out, base_addr)
        lines, structured = self._structure(blocks_out, base_addr)
        # Inline single-use temp assignments into a following
        # return (alias temps and result temps).
        changed = True
        while changed and lines:
            changed = False
            for i, line in enumerate(lines[:-1]):
                m = re.match(
                    r"^(\s*)(_v_\w+|_tmp_\d+)\s*=(?!=)\s*(.+)$", line)
                if not m:
                    continue
                name, rhs = m.group(2), m.group(3)
                uses = [j for j in range(i + 1, len(lines))
                        if re.search(r"\b" + re.escape(name) + r"\b",
                                     lines[j])]
                if len(uses) != 1:
                    continue
                j = uses[0]
                if re.match(r"\s*" + re.escape(name) + r"\s*=(?!=)",
                            lines[j]):
                    continue
                indent = len(m.group(1))
                use_indent = len(lines[j]) - len(lines[j].lstrip())
                if use_indent != indent or any(
                        re.match(r"\s*(for|while|if|elif|else|try|"
                                 r"except)\b", between)
                        for between in lines[i + 1:j]):
                    continue
                if lines[j].strip() == f"return {name}":
                    lines = lines[:i] + lines[i + 1:j] + \
                        [lines[j].replace(name, rhs)] + lines[j + 1:]
                    changed = True
                    break
                if re.match(r"^\s*(_v_\w+|_tmp_\d+)\s*=(?!=)",
                            lines[j]) and "(" not in rhs:
                    lines[j] = re.sub(
                        r"\b" + re.escape(name) + r"\b", rhs,
                        lines[j])
                    lines = lines[:i] + lines[i + 1:]
                    changed = True
                    break
        # Chained comparison: `if C: D` followed by `append(C)`
        # is `append(C and D)` (the second comparison only runs
        # when the first holds).
        for i in range(len(lines) - 2):
            m = re.match(r"^(\s*)if (.+):$", lines[i])
            if not m:
                continue
            indent, cond = m.group(1), m.group(2)
            bare = lines[i + 1].strip()
            if not lines[i + 1].startswith(indent + "    ") \
                    or not re.search(r"(==|!=|<=|>=|<|>)", bare) \
                    or "=" in bare.replace("==", "").replace(
                        "!=", "").replace("<=", "").replace(">=", ""):
                continue
            append_m = re.match(
                r"^" + re.escape(indent) +
                r"(.+\.append\()" + re.escape(cond) + r"\)$",
                lines[i + 2])
            if append_m:
                lines = lines[:i] + [
                    f"{indent}{append_m.group(1)}{cond} and "
                    f"{bare})"] + lines[i + 3:]
                break
        # Two sequential conditionals on the same condition, each
        # returning the same expression, are one conditional with
        # both assignments (quotient/remainder style):
        #   if C: A; return R   B   if C: D; return R   E; return R
        # becomes if C: A; D else: B; E; return R.
        for i in range(len(lines)):
            m = re.match(r"^if (.+):$", lines[i])
            if not m:
                continue
            cond = m.group(1)
            j = i + 1
            first = []
            while j < len(lines) and lines[j].startswith("    "):
                first.append(lines[j][4:])
                j += 1
            if not first or not first[-1].startswith("return "):
                continue
            ret = first[-1]
            k = j
            middle = []
            while k < len(lines) and not re.match(
                    r"^if .+:$", lines[k]) \
                    and not lines[k].startswith("    "):
                middle.append(lines[k])
                k += 1
            if k >= len(lines) or lines[k] != f"if {cond}:":
                continue
            second = []
            k += 1
            while k < len(lines) and lines[k].startswith("    "):
                second.append(lines[k][4:])
                k += 1
            if not second or second[-1] != ret:
                continue
            tail = []
            while k < len(lines) and not lines[k].startswith("    "):
                tail.append(lines[k])
                k += 1
            if not tail or tail[-1] != ret:
                continue
            merged = [f"if {cond}:"]
            merged += ["    " + s for s in first[:-1] + second[:-1]]
            merged.append("else:")
            merged += ["    " + s for s in middle + tail[:-1]]
            merged.append(ret)
            lines = lines[:i] + merged + lines[k:]
            break
        # A bare attribute load immediately before `return <temp>`
        # is the actual return value (the temp holds an earlier
        # branch's value in the merged return block).
        for i in range(len(lines) - 1):
            bare = re.match(r"^(\s*)([\w.]+\.[\w]+)\s*$", lines[i])
            ret = re.match(r"^\s*return (_v_\w+|_tmp_\d+)\s*$",
                           lines[i + 1])
            if bare and ret:
                lines[i + 1] = f"{bare.group(1)}return {bare.group(2)}"
        # Drop bare value statements and self-assignments left by
        # attribute reload plumbing.
        lines = [line for line in lines
                 if not (re.match(r"^\s*[\w.]+\s*$", line)
                         and line.strip() not in (
                             "break", "continue", "pass", "return"))
                 and not re.match(r"^(\s*)([\w.]+)\s*=\s*\2\s*$",
                                  line)]
        handler = self._detect_except_handler()
        if handler is not None and lines \
                and not any(line.strip().startswith("except")
                            for line in lines):
            if all(h_lines is not None for _exc, h_lines in handler) \
                    and "__nuitka_unknown__" not in "\n".join(lines):
                # Proven shape: a raising call/binop assignment is
                # the try body; a following return of exactly that
                # temp stays in the try, other following lines are
                # the else clause.
                start = None
                for i, line in enumerate(lines):
                    if re.search(r"\(|//|[^<>=!]=[^=].*"
                                 r"(\+|-|\*|/|%|\*\*)", line) \
                            and not line.strip().startswith(
                                ("return", "if", "while", "for")):
                        start = i
                        break
                if start is None:
                    start = len(lines) - 1
                m = re.match(r"^([A-Za-z_]\w*)\s*=(?!=)",
                             lines[start].strip())
                try_end = start + 1
                if m and try_end < len(lines) and lines[
                        try_end].strip() == f"return {m.group(1)}":
                    try_end += 1
                new_lines = lines[:start] + ["try:"] + [
                    "    " + line for line in lines[start:try_end]]
                for exc_name, h_lines in handler:
                    new_lines.append(f"except {exc_name}:")
                    new_lines += ["    " + line for line in h_lines]
                if try_end < len(lines):
                    new_lines.append("else:")
                    new_lines += ["    " + line
                                  for line in lines[try_end:]]
                lines = new_lines
                self.note("except handler(s) "
                          + ", ".join(exc for exc, _ in handler)
                          + " proven by PyExc match and handler "
                            "region execution")
            else:
                for exc_name, h_lines in handler:
                    if h_lines is None:
                        self.unknown(
                            f"except {exc_name} handler present "
                            f"(PyExc match) but its body was not "
                            f"recovered")
        # A local/temp read before it is assigned on some path is
        # a merge whose other side was not recovered.  Initialise
        # it explicitly and name the unknown, instead of letting
        # the recovered body die with UnboundLocalError that hides
        # every later statement.
        unbound = _unbound_locals(lines, set(self.arg_names)
                                  | set(self.free_vars))
        if unbound:
            for name in unbound:
                self.unknown(
                    f"local {name} read before assignment on some "
                    f"path (merge value not recovered); "
                    f"initialised to None")
            lines = [f"{name} = None  # merge value not recovered"
                     for name in unbound] + lines
        recovered = structured and not self.unknowns and bool(lines)
        if not lines:
            self.unknown("no statements recovered")
            recovered = False
        if any("__nuitka_unknown__" in line for line in lines):
            if not any("unknown" in u for u in self.unknowns):
                self.unknown("body contains unknown placeholder(s)")
            recovered = False
        confidence = "high" if recovered else \
            ("medium" if lines and len(self.unknowns) <= 3 else "low")
        return {"lines": lines, "recovered": recovered,
                "confidence": confidence, "evidence": self.evidence,
                "unknowns": self.unknowns, "blocks": blocks_out,
                "creation_events": list(self.creation_events)}

    def _apply_iterator_loops(self, blocks_out):
        """Rewrite proven iterator loops as for-marker headers.

        A loop is proven by the recorded exhaustion edge: next()
        NULL check -> StopIteration handler -> loop exit.  The
        header's ``x = next(it)`` statement becomes the structurer's
        ``# for x in <iterable>:`` marker and the header terminator
        becomes the exhaustion condition to the exit block; the
        handler block (exception plumbing) is dropped.  Without a
        proven exit the loop stays as-is and is named unknown, so
        a while-True shape never silently claims completeness.
        """
        if not self.iter_loops:
            return blocks_out
        by_addr = {b["addr"]: b for b in blocks_out}
        drop = set()
        for loop in self.iter_loops:
            header = by_addr.get(loop["header"])
            if header is None:
                continue
            if loop["exit"] is None or loop["exit"] not in by_addr:
                # The handler may match StopIteration via a helper
                # call instead of an inline compare; a
                # PyExc_StopIteration GOT load in the handler
                # region proves exhaustion, and the handler chain
                # itself is the exit path.
                handler = loop["handler"]
                proven = False
                seen = set()
                stack = [handler]
                while stack and len(seen) < 60:
                    addr = stack.pop()
                    if addr in seen or addr not in self.block_insns:
                        continue
                    seen.add(addr)
                    for ins in self.block_insns[addr]:
                        for op in ins.operands:
                            if op["kind"] == "mem" and op.get(
                                    "rip_target") is not None \
                                    and self.binary.got_symbols.get(
                                        op["rip_target"]) == \
                                    "PyExc_StopIteration":
                                proven = True
                        if ins.mnemonic.startswith("j") \
                                and ins.operands \
                                and ins.operands[0]["kind"] == "imm":
                            stack.append(ins.operands[0]["value"])
                    greater = [a for a in self.block_insns
                               if a > addr]
                    if greater:
                        stack.append(min(greater))
                if proven and handler in by_addr:
                    loop["exit"] = handler
                    self.note(f"StopIteration handler at "
                              f"{handler:#x} proven by GOT load; "
                              f"handler chain is the loop exit")
                else:
                    self.unknown(
                        "iterator exhaustion exit not recovered "
                        f"(next() NULL handler at "
                        f"{loop['handler']:#x} has no proven "
                        "StopIteration exit)")
                    continue
            name = loop["name"]
            stmts = []
            replaced = False
            for stmt in header["stmts"]:
                m = re.match(r"^([A-Za-z_]\w*)\s*=\s*next\(.*\)$",
                             stmt.strip())
                if m and not replaced:
                    name = name or m.group(1)
                    stmts.append(None)  # marker placeholder
                    replaced = True
                else:
                    stmts.append(stmt)
            if name is None:
                self.unknown(
                    "iterator loop variable name not recovered "
                    f"(header at {loop['header']:#x})")
                continue
            iterator = self._unwrap(loop["iterator"])
            if iterator[0] == "call" and iterator[1] == ("name", "iter") \
                    and len(iterator[2]) == 1:
                iterable = _render(iterator[2][0])
            else:
                iterable = _render(loop["iterator"])
            marker = f"# for {name} in {iterable}:"
            if replaced:
                header["stmts"] = [marker if s is None else s
                                   for s in stmts]
            else:
                header["stmts"] = [marker] + header["stmts"]
            header["terminator"] = {
                "kind": "cond", "target": loop["exit"],
                "cond": f"{name} is None", "invert": False,
                "fall": loop["body"]}
            handler = loop["handler"]
            if handler in by_addr and handler != loop["exit"]:
                others = [b for b in blocks_out
                          if b["addr"] != loop["header"]
                          and b["terminator"].get("target") == handler]
                if not others:
                    drop.add(handler)
            self.note(f"iterator loop at {loop['header']:#x} "
                      f"recovered as for {name} in {iterable} "
                      f"(StopIteration exit {loop['exit']:#x})")
        if drop:
            blocks_out = [b for b in blocks_out
                          if b["addr"] not in drop]
        return blocks_out

    def _prune_unreachable(self, blocks_out, base_addr):
        """Drop blocks not reachable on the chosen CFG.

        Pruned internal/error branches can leave handler remnants
        executed but unreachable once the semantic edge is chosen;
        the structurer requires every block reachable.  A dropped
        block with real statements is named, not silently lost.
        """
        by_addr = {b["addr"]: b for b in blocks_out}
        if base_addr not in by_addr:
            return blocks_out
        seen = set()
        stack = [base_addr]
        while stack:
            addr = stack.pop()
            if addr in seen or addr not in by_addr:
                continue
            seen.add(addr)
            term = by_addr[addr]["terminator"]
            if term["kind"] in ("jump", "fallthrough"):
                if term.get("target") is not None:
                    stack.append(term["target"])
            elif term["kind"] == "cond":
                if term.get("target") is not None:
                    stack.append(term["target"])
                if term.get("fall") is not None:
                    stack.append(term["fall"])
        dropped = [b for b in blocks_out if b["addr"] not in seen]
        for block in dropped:
            real = [s for s in block["stmts"]
                    if not s.strip().startswith("#")]
            if real:
                self.unknown(
                    f"unreachable block {block['addr']:#x} with "
                    f"statements dropped: {real[:2]}")
        if dropped:
            self.note(f"dropped {len(dropped)} unreachable "
                      f"handler/plumbing block(s)")
        return [b for b in blocks_out if b["addr"] in seen]

    def _inline_return_joins(self, blocks_out, base_addr):
        """Inline a shared return block into its jump predecessors.

        Compiled code assigns a result variable on each branch and
        jumps to one return block; that cross-jump merge defeats
        structuring.  Duplicating the return statement into each
        predecessor is semantics-preserving.
        """
        changed = True
        while changed:
            changed = False
            by_addr = {b["addr"]: b for b in blocks_out}
            for block in list(blocks_out):
                if block["addr"] == base_addr:
                    continue
                if block["terminator"]["kind"] != "return":
                    continue
                real = [s for s in block["stmts"]
                        if not s.strip().startswith("#")]
                if not real or not all(
                        s.strip().startswith("return")
                        for s in real):
                    continue
                preds = [b for b in blocks_out
                         if b["terminator"]["kind"] in (
                             "jump", "fallthrough")
                         and b["terminator"].get("target")
                         == block["addr"]]
                if not preds:
                    continue
                for pred in preds:
                    pred["stmts"] = pred["stmts"] + real
                    pred["terminator"] = {
                        "kind": "return", "target": None,
                        "cond": None, "invert": False}
                changed = True
            # Drop blocks no terminator references any more (the
            # inlined return join); reachability pruning with its
            # unknown-naming is for genuinely lost code.
            referenced = {base_addr}
            for b in blocks_out:
                term = b["terminator"]
                for key in ("target", "fall"):
                    if term.get(key) is not None:
                        referenced.add(term[key])
            blocks_out = [b for b in blocks_out
                          if b["addr"] in referenced]
        return blocks_out

    def _collapse_empty_blocks(self, blocks_out, base_addr):
        """Redirect edges through empty plumbing blocks.

        Handler/frame-sync chains are long runs of empty blocks;
        merges through them defeat structuring.  An empty block
        with a single successor is transparent.
        """
        changed = True
        while changed:
            changed = False
            by_addr = {b["addr"]: b for b in blocks_out}
            for block in list(blocks_out):
                if block["addr"] == base_addr:
                    continue
                real = [s for s in block["stmts"]
                        if not s.strip().startswith("#")]
                if real:
                    continue
                term = block["terminator"]
                if term["kind"] not in ("jump", "fallthrough"):
                    continue
                succ = term.get("target")
                if succ is None or succ == block["addr"] \
                        or succ not in by_addr:
                    continue
                for other in blocks_out:
                    oterm = other["terminator"]
                    for key in ("target", "fall"):
                        if oterm.get(key) == block["addr"]:
                            oterm[key] = succ
                            changed = True
            referenced = {base_addr}
            for b in blocks_out:
                for key in ("target", "fall"):
                    if b["terminator"].get(key) is not None:
                        referenced.add(b["terminator"][key])
            blocks_out = [b for b in blocks_out
                          if b["addr"] in referenced]
        return blocks_out

    def _drop_dead_assignments(self, blocks_out):
        """Drop assignments to promoted/materialised temps that are
        never read (frame-slot spills, NotImplemented markers,
        refcount temps).  A dead assignment whose RHS is a real
        call keeps the call as a bare statement for its side
        effect; an unknown-placeholder RHS is dropped with it.
        """
        temps = set(self.promoted.values()) | {
            f"_v_{r}" for r in self.materialise_regs}
        if not temps:
            return blocks_out
        used = set()
        for block in blocks_out:
            texts = list(block["stmts"])
            if block["terminator"].get("cond"):
                texts.append(block["terminator"]["cond"])
            for text in texts:
                for name in temps:
                    if not re.search(r"\b" + re.escape(name) + r"\b",
                                     text):
                        continue
                    if re.match(re.escape(name) + r"\s*=(?!=)", text):
                        # Read on the RHS of its own assignment?
                        rhs = text.split("=", 1)[1]
                        if re.search(r"\b" + re.escape(name) + r"\b",
                                     rhs):
                            used.add(name)
                    else:
                        used.add(name)
        # An assignment overwritten before any read (register
        # initialised from a spill, then from the real local) is
        # dead too when its RHS has no side effect.  Scan the
        # flattened statement sequence, stopping at conditional
        # or return terminators.
        flat = []
        for bi, block in enumerate(blocks_out):
            for si, stmt in enumerate(block["stmts"]):
                flat.append((bi, si, stmt))
            if block["terminator"]["kind"] in ("cond", "return"):
                flat.append((bi, None, None))
        drop = set()
        for i, (bi, si, stmt) in enumerate(flat):
            if stmt is None:
                continue
            m = re.match(r"^([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$",
                         stmt.strip())
            if not m or m.group(1) not in temps:
                continue
            if "(" in m.group(2) \
                    and "__nuitka_unknown__" not in m.group(2):
                continue
            for _bi2, _si2, later in flat[i + 1:]:
                if later is None:
                    break
                lm = re.match(
                    re.escape(m.group(1)) + r"\s*=(?!=)\s*(.+)$",
                    later.strip())
                if lm:
                    if not re.search(
                            r"\b" + re.escape(m.group(1)) + r"\b",
                            lm.group(1)):
                        drop.add((bi, si))
                    break
                if re.search(r"\b" + re.escape(m.group(1))
                             + r"\b", later):
                    break
        if drop:
            for bi, block in enumerate(blocks_out):
                block["stmts"] = [
                    s for si, s in enumerate(block["stmts"])
                    if (bi, si) not in drop]
        dead = temps - used
        if not dead:
            return blocks_out
        for block in blocks_out:
            stmts = []
            for stmt in block["stmts"]:
                m = re.match(r"^([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$",
                             stmt.strip())
                if m and m.group(1) in dead:
                    rhs = m.group(2)
                    if "__nuitka_unknown__" in rhs:
                        continue
                    pid = self._line_pids.get((block["addr"], stmt))
                    if pid is not None and pid not in \
                            self.pending_names and self.pending.get(
                                pid, {}).get("consumed"):
                        # The pending value was already rendered
                        # inline at its use; this slot copy is not
                        # a second call.
                        continue
                    if "(" in rhs and not rhs.startswith(
                            ("[", "{", "(")):
                        stmts.append(rhs)  # keep call side effect
                    continue
                stmts.append(stmt)
            block["stmts"] = stmts
        self.note(f"dropped dead temp assignments: {sorted(dead)}")
        return blocks_out

    def _order_blocks(self, blocks_out, base_addr):
        """Order blocks so fallthrough successors are adjacent.

        The structuring stage treats the next block in the list as
        the implicit fallthrough successor, so emit execution chains
        (entry, then fallthrough links) before unrelated blocks.
        """
        by_addr = {b["addr"]: b for b in blocks_out}
        ordered = []
        seen = set()

        def fallthrough_of(block):
            term = block["terminator"]
            if term["kind"] in ("fallthrough", "cond"):
                # Physical fallthrough: the block starting right after
                # this block's last instruction is not recorded, so
                # use the recorded target for fallthrough and the
                # smallest greater block address for cond.
                if term["kind"] == "fallthrough":
                    return term.get("target")
                if term.get("fall") in by_addr:
                    return term["fall"]
                greater = [a for a in by_addr
                           if a > block["addr"] and a not in seen]
                return min(greater) if greater else None
            return None

        starts = [base_addr] + sorted(by_addr)
        for start in starts:
            addr = start
            while addr in by_addr and addr not in seen:
                seen.add(addr)
                block = by_addr[addr]
                ordered.append(block)
                nxt = fallthrough_of(block)
                if nxt is None or nxt in seen:
                    term = block["terminator"]
                    nxt = term.get("target")
                addr = nxt
        return ordered

    def _machine_promoted_names(self):
        """Promoted slot names whose stores are all machine values."""
        machine_tags = {"unknown", "memload", "machine", "addr",
                        "int", "status", "slotref", "tstate", "pars",
                        "moddict", "module", "cstr", "code"}
        machine = set()
        changed = True
        while changed:
            changed = False
            for key, name in self.promoted.items():
                if name in machine:
                    continue
                stores = self.slot_stores.get(key) or []
                if not stores:
                    continue

                def is_machine(expr):
                    expr = self._unwrap(expr)
                    if expr[0] in machine_tags:
                        return True
                    return expr[0] == "name" and expr[1] in machine

                if all(is_machine(entry["expr"])
                       for _b, entry in stores):
                    machine.add(name)
                    changed = True
        if machine:
            self.note(f"promoted machine slots suppressed: "
                      f"{sorted(machine)}")
        return machine

    def _promote_multiblock_slots(self):
        for key, stores in self.slot_stores.items():
            blocks = {b for b, _ in stores}
            if len(blocks) > 1 and key not in self.promoted:
                name = f"_tmp_{len(self.promoted) + 1}"
                self.promoted[key] = name
                self.note(f"stack slot {key:#x} promoted to {name} "
                          f"(stored in {len(blocks)} blocks)")

    def _structure(self, blocks_out, base_addr):
        if not blocks_out:
            return [], False
        # Try the structuring stage when present.
        try:
            from . import structure as _structure_mod
            fn = getattr(_structure_mod, "structure_blocks", None)
            if fn is not None:
                result = fn([{"addr": b["addr"], "stmts": list(b["stmts"]),
                              "terminator": dict(b["terminator"])}
                             for b in blocks_out])
                if result:
                    self.note("structured by structure.structure_blocks")
                    return list(result), True
                self.note("structure.structure_blocks returned None")
        except Exception as exc:  # structuring must never break lifting
            self.note(f"structure.structure_blocks unavailable: {exc}")
        # Linear fallback with explicit branch comments.
        has_branch = any(b["terminator"]["kind"] in ("cond", "jump")
                         for b in blocks_out)
        lines = []
        targets = {b["terminator"]["target"] for b in blocks_out
                   if b["terminator"].get("target") is not None}
        for block in blocks_out:
            if block["addr"] in targets and block["addr"] != base_addr:
                lines.append(f"# block {block['addr']:#x}:")
            lines.extend(block["stmts"])
            term = block["terminator"]
            if term["kind"] == "cond":
                lines.append(f"# branch to {term['target']:#x} "
                             f"if {term['cond']}")
            elif term["kind"] == "jump" and term["target"] is not None:
                # Suppress jumps to the immediately following block.
                nxt = [b["addr"] for b in blocks_out
                       if b["addr"] > block["addr"]]
                if not nxt or term["target"] != min(nxt):
                    lines.append(f"# jump to {term['target']:#x}")
        if has_branch:
            self.unknown("control flow not structured "
                         "(linearised with branch comments)")
        return lines, not has_branch


def classification_evidence(ins) -> str:
    return f"call at {ins.addr:#x}"


# ------------------------------------------------------------- entry point

def _normalise_sections(constants_sections):
    if isinstance(constants_sections, dict):
        sections = constants_sections.get("sections") or []
    elif isinstance(constants_sections, (list, tuple)):
        sections = list(constants_sections)
    else:
        sections = []
    by_name = {}
    for section in sections:
        if isinstance(section, dict) and "constants" in section:
            by_name[str(section.get("name") or "")] = \
                list(section.get("constants") or [])
    return by_name


def _normalise_attribution(attribution):
    if not isinstance(attribution, dict):
        return {}
    modules = attribution.get("modules")
    if isinstance(modules, dict):
        return modules
    # Tolerate being handed the modules dict directly.
    if attribution and all(isinstance(v, dict) for v in
                           attribution.values()):
        return attribution
    return {}


def _code_record_for(consts, func):
    idx = func.get("code_index")
    if isinstance(idx, int) and 0 <= idx < len(consts):
        rec = consts[idx]
        if hasattr(rec, "qualname"):
            return rec
    qual = func.get("qualname")
    for rec in consts:
        if hasattr(rec, "qualname") and rec.qualname == qual:
            return rec
    return None


def recover_bodies(data, fmt, native_info, attribution,
                   constants_sections, jobs: int = 1) -> dict:
    """Recover function/module bodies for attributed native functions.

    Returns ``{"available", "reason", "bodies", "unknowns"}`` where
    ``bodies`` maps ``(module, qualname)`` to ``{"lines", "recovered",
    "confidence", "evidence", "unknowns"}`` (lines have no leading
    indentation).  Never raises on malformed input.

    ``jobs > 1`` distributes the per-function lifting over that
    many worker processes after the shared setup (binary image,
    module constants, global-constants inference) has run once in
    the parent.  Results are reassembled in the original order and
    are identical to the serial run; any multiprocessing failure
    falls back to serial recovery.
    """
    result = {"available": False, "reason": "", "bodies": {},
              "unknowns": []}
    try:
        return _recover_bodies(data, fmt, native_info, attribution,
                               constants_sections, result, jobs)
    except Exception as exc:  # last-resort guard: report, don't crash
        result["reason"] = f"body recovery failed: {exc!r}"
        result["unknowns"].append(result["reason"])
        return result


# Worker state inherited across fork: (binary, data, sections_by_name).
# Set in the parent immediately before the pool is created so the
# (large) image and constants are never pickled per task.
_WORKER_STATE = None


def _recover_one_task(task):
    index, module, func, qualname = task
    binary, data, sections_by_name = _WORKER_STATE
    consts = sections_by_name.get(module) or []
    return index, _recover_one(binary, data, module, func, consts,
                               qualname)


def _recover_tasks_parallel(binary, data, sections_by_name, tasks,
                            jobs):
    """Run _recover_one tasks on a fork pool; None on any failure.

    ``tasks`` is a list of (module, func, qualname) in final order.
    The returned list is in the same order.  A bounded overall
    deadline (per-function time budget spread over the workers,
    plus slack) guarantees no hang: on expiry the pool is
    terminated and None tells the caller to fall back to serial.
    """
    global _WORKER_STATE
    try:
        import multiprocessing as mp
        ctx = mp.get_context("fork")
    except (ImportError, ValueError):
        return None
    workers = max(1, min(int(jobs), len(tasks)))
    indexed = [(i, module, func, qualname)
               for i, (module, func, qualname) in enumerate(tasks)]
    deadline = max(60.0, len(tasks) * (_TIME_BUDGET_S + 1.0)
                   / workers + 30.0)
    _WORKER_STATE = (binary, data, sections_by_name)
    pool = None
    try:
        pool = ctx.Pool(processes=workers)
        chunksize = max(1, len(tasks) // (workers * 8))
        async_result = pool.map_async(_recover_one_task, indexed,
                                      chunksize=chunksize)
        pool.close()
        results = async_result.get(timeout=deadline)
        pool.join()
    except Exception:
        if pool is not None:
            pool.terminate()
            pool.join()
        return None
    finally:
        _WORKER_STATE = None
    ordered = [None] * len(tasks)
    for index, body in results:
        ordered[index] = body
    if any(body is None for body in ordered):
        return None
    return ordered


def _recover_bodies(data, fmt, native_info, attribution,
                    constants_sections, result, jobs=1):
    if not isinstance(data, (bytes, bytearray)) or not data:
        result["reason"] = "no binary data"
        return result
    data = bytes(data)
    fmt = fmt if isinstance(fmt, dict) else {}
    arch = str(fmt.get("arch_canonical") or fmt.get("arch") or "")
    profile = profile_for_arch(arch) if arch else \
        profile_for_arch("x86_64")
    if profile is None:
        result["reason"] = (
            f"body recovery does not support arch {arch!r} "
            f"(supported: x86_64, aarch64, arm32, x86)")
        return result
    if str(fmt.get("endian") or "little") not in ("little", ""):
        result["reason"] = (
            f"body recovery does not support "
            f"{fmt.get('endian')}-endian {arch} binaries")
        return result
    native_info = native_info if isinstance(native_info, dict) else {}
    modules = _normalise_attribution(attribution)
    if not modules:
        result["reason"] = "no attribution data"
        return result
    sections_by_name = _normalise_sections(constants_sections)
    binary = _Binary(data, native_info, profile)
    # Register every module's constants (plus a global section when an
    # address for it is supplied) so const loads and accessor
    # classification can resolve names.
    for module, info in modules.items():
        if not isinstance(info, dict):
            continue
        base = info.get("mod_consts_addr")
        consts = sections_by_name.get(module)
        if isinstance(base, int) and base and consts:
            binary.mod_consts.append((base, consts))
        global_base = info.get("global_consts_addr") or \
            (attribution.get("global_consts_addr")
             if isinstance(attribution, dict) else None)
        global_consts = sections_by_name.get("")
        if isinstance(global_base, int) and global_base and global_consts:
            if (global_base, global_consts) not in binary.mod_consts:
                binary.mod_consts.append((global_base, global_consts))

    global_consts = sections_by_name.get("")
    if global_consts and not any(
            consts is global_consts for _, consts in binary.mod_consts):
        # The loadConstantsBlob pattern scan is x86-64 shaped; on
        # other architectures the global base must come from
        # attribution, and its absence is named, not guessed.
        inferred = _infer_global_consts(binary, data) \
            if profile.arch == "x86_64" else None
        if inferred:
            binary.mod_consts.append((inferred, global_consts))
            result["unknowns"].append(
                f"global constants base inferred at {inferred:#x} "
                f"from loadConstantsBlob pattern")
        elif profile.arch != "x86_64":
            result["unknowns"].append(
                f"global constants base not inferred for "
                f"{profile.arch} (no attribution address); global "
                f"constant loads stay named unknowns")
    tasks = []
    count = 0
    for module, info in modules.items():
        if not isinstance(info, dict):
            continue
        for func in info.get("functions") or []:
            if count >= _MAX_BODIES:
                result["unknowns"].append(
                    f"body cap {_MAX_BODIES} reached")
                break
            if not isinstance(func, dict):
                continue
            count += 1
            qualname = str(func.get("qualname") or func.get("name")
                           or "?")
            tasks.append((str(module), func, qualname))
    recovered = None
    try:
        jobs = int(jobs)
    except (TypeError, ValueError):
        jobs = 1
    if jobs > 1 and len(tasks) >= 8:
        recovered = _recover_tasks_parallel(
            binary, data, sections_by_name, tasks, jobs)
        if recovered is None:
            result["unknowns"].append(
                "parallel body recovery unavailable or timed out; "
                "fell back to serial")
    if recovered is None:
        recovered = [
            _recover_one(binary, data, module, func,
                         sections_by_name.get(module) or [], qualname)
            for module, func, qualname in tasks]
    bodies = {}
    for (module, _func, qualname), body in zip(tasks, recovered):
        bodies[(module, qualname)] = body
    result["bodies"] = bodies
    result["available"] = bool(bodies)
    result["reason"] = (f"{len(bodies)} attributed function(s) processed"
                        if bodies else "no attributed functions")
    for (module, qualname), body in bodies.items():
        for unknown in body["unknowns"]:
            result["unknowns"].append(f"{module}:{qualname}: {unknown}")
    return result


def _recover_one(binary, data, module, func, consts, qualname):
    is_module = qualname == "<module>" or func.get("kind") == "module"
    impl_addr = func.get("impl_addr")
    impl_offset = func.get("impl_offset")
    impl_size = func.get("impl_size")
    evidence = []
    if func.get("evidence"):
        ev = func["evidence"]
        evidence.extend(ev if isinstance(ev, list) else [str(ev)])
    if not isinstance(impl_addr, int) or not impl_addr:
        return {"lines": [], "recovered": False, "confidence": "low",
                "evidence": evidence,
                "unknowns": ["no impl address attributed"]}
    if binary.profile.arch == "arm32" and impl_addr & 1:
        evidence.append("Thumb function (impl address has the "
                        "Thumb bit set)")
        impl_addr &= ~1
        impl_offset = None
    # An impl address inside a known data section is an attribution
    # error, not code: name it instead of decoding data as a body.
    code_secs = [s for s in binary.sections
                 if (s.get("name") or "") in (".text", "__text")
                 or (s.get("name") or "").endswith("__text")]
    if code_secs and not any(
            (s.get("address") or 0) <= impl_addr
            < (s.get("address") or 0) + (s.get("size") or 0)
            for s in code_secs):
        return {"lines": [], "recovered": False, "confidence": "low",
                "evidence": evidence,
                "unknowns": [f"impl address {impl_addr:#x} is not in "
                             f"a code section (attribution error)"]}
    offset = impl_offset if isinstance(impl_offset, int) \
        and 0 <= impl_offset < len(data) else binary.addr_to_offset(impl_addr)
    if offset is None:
        return {"lines": [], "recovered": False, "confidence": "low",
                "evidence": evidence,
                "unknowns": [f"impl address {impl_addr:#x} not mapped "
                             f"in the image"]}
    if not isinstance(impl_size, int) or impl_size <= 0:
        # Estimate from the next known function start, capped.
        starts = binary.func_starts
        i = bisect.bisect_right(starts, impl_addr)
        if i < len(starts):
            impl_size = min(starts[i] - impl_addr, _MAX_IMPL_SIZE)
            evidence.append(f"impl size estimated as {impl_size} from "
                            f"next function start")
        else:
            impl_size = 0x1000
            evidence.append("impl size unknown; scanning 0x1000 bytes")
    if impl_size > _MAX_IMPL_SIZE:
        evidence.append(f"impl size {impl_size} capped at "
                        f"{_MAX_IMPL_SIZE}")
        impl_size = _MAX_IMPL_SIZE
    starts = binary.func_starts
    i = bisect.bisect_right(starts, impl_addr)
    if i < len(starts) and starts[i] > impl_addr:
        impl_size = min(impl_size, starts[i] - impl_addr)
    blob = data[offset:offset + impl_size]
    code_record = _code_record_for(consts, func)
    lift = _FunctionLift(binary, module, func, consts, code_record,
                         is_module)
    try:
        body = lift.run(blob, impl_addr)
    except Exception as exc:
        return {"lines": [], "recovered": False, "confidence": "low",
                "evidence": evidence,
                "unknowns": [f"lifting failed: {exc!r}"]}
    body.pop("blocks", None)
    code_kind = getattr(code_record, "code_kind", None) \
        if code_record is not None else None
    if code_kind in ("coroutine", "asyncgen"):
        # Await suspension reaches the lifter as next(awaitable):
        # the coroutine context advances the awaited object with
        # the iterator protocol.  A bare/assigned next(<call>) in
        # a coroutine body is that suspension, rendered as await.
        changed = False
        new_lines = []
        for line in body["lines"]:
            m = re.match(r"^(\s*(?:[A-Za-z_]\w*\s*=\s*)?)next\((.+)\)$",
                         line)
            if m and "(" in m.group(2):
                new_lines.append(f"{m.group(1)}await {m.group(2)}")
                changed = True
            else:
                new_lines.append(line)
        if changed:
            body["lines"] = new_lines
            body["evidence"].append(
                "await suspension recovered from next(awaitable) "
                "in coroutine context")
    if code_kind and code_kind != "normal":
        # yield/await suspension is only partly modelled: a body
        # with no recovered yield/await can never claim full
        # recovery, and is named as such.
        text = "\n".join(body["lines"])
        if not re.search(r"\b(yield|await)\b", text):
            body["unknowns"].append(
                f"{code_kind} body: yield/await suspension "
                f"not modelled")
            body["recovered"] = False
            if body["confidence"] == "high":
                body["confidence"] = "medium"
    body["evidence"] = evidence + body["evidence"]
    if func.get("confidence"):
        body["evidence"].append(
            f"attribution confidence: {func['confidence']}")
    return body


def _infer_global_consts(binary: _Binary, data: bytes):
    """Find &global_constants via the loadConstantsBlob call pattern.

    The blob loader is called as ``load(tstate, &consts, "name")``;
    for the global section the name is the empty string, so look for
    ``lea rsi, [writable]`` + ``lea rdx, [empty cstr]`` + ``call``.
    Returns the base address or None.  Bounded scan of code sections.
    """
    from .x86decode import decode as _decode

    def writable_target(target):
        return any(
            (sec.get("address") or 0) <= target
            < (sec.get("address") or 0) + (sec.get("size") or 0)
            and (sec.get("name") or "") in (".bss", ".data",
                                            "__bss", "__data")
            for sec in binary.sections)

    # Fast path: byte-pattern scan for lea rsi/rdx, [rip+disp32].
    # Decoding a multi-megabyte .text linearly to find one call
    # site dominates setup (measured >100 s on a standalone
    # fixture); the pattern scan is milliseconds and validates
    # the same conditions (writable target, empty-string name,
    # nearby call into the text section).
    for section in binary.sections:
        name = section.get("name") or ""
        if name not in (".text", "__text") \
                and not name.endswith("__text"):
            continue
        base = section.get("address") or 0
        off = section.get("offset") or 0
        size = section.get("size") or 0
        if size <= 0:
            continue
        blob = data[off:off + size]
        pos = 0
        while True:
            pos = blob.find(b"\x48\x8d\x35", pos)
            if pos < 0 or pos + 7 > len(blob):
                break
            disp = struct.unpack_from("<i", blob, pos + 3)[0]
            target = base + pos + 7 + disp
            pos += 1
            if not writable_target(target):
                continue
            window_lo = max(0, pos - 1 - 48)
            window = blob[window_lo:pos - 1 + 64]
            rdx = window.find(b"\x48\x8d\x15")
            if rdx < 0:
                continue
            rdx_pos = window_lo + rdx
            if rdx_pos + 7 > len(blob):
                continue
            name_disp = struct.unpack_from("<i", blob, rdx_pos + 3)[0]
            name_addr = base + rdx_pos + 7 + name_disp
            noff = binary.addr_to_offset(name_addr)
            if noff is None or data[noff:noff + 1] != b"\x00":
                continue
            after = max(pos - 1, rdx_pos) + 7
            call = blob.find(b"\xe8", after, after + 35)
            if call < 0 or call + 5 > len(blob):
                continue
            call_disp = struct.unpack_from("<i", blob, call + 1)[0]
            call_target = base + call + 5 + call_disp
            if base <= call_target < base + size:
                return target
    for section in binary.sections:
        name = section.get("name") or ""
        if name not in (".text", "__text") and not name.endswith("__text"):
            continue
        base = section.get("address") or 0
        off = section.get("offset") or 0
        # Bounded fallback for non-standard encodings; the fast
        # path above covers the documented pattern at any offset.
        size = min(section.get("size") or 0, 2 * 1024 * 1024)
        if size <= 0:
            continue
        insns = _decode(data[off:off + size], base, max_insns=300000)
        for i, ins in enumerate(insns):
            if ins.mnemonic != "lea" or len(ins.operands) != 2 \
                    or ins.operands[0].get("name") != "rsi":
                continue
            target = ins.operands[1].get("rip_target")
            if target is None:
                continue
            # Must point into a writable section.
            writable = any(
                (sec.get("address") or 0) <= target
                < (sec.get("address") or 0) + (sec.get("size") or 0)
                and (sec.get("name") or "") in (".bss", ".data",
                                                "__bss", "__data")
                for sec in binary.sections)
            if not writable:
                continue
            for j in range(max(0, i - 6), min(i + 6, len(insns))):
                nxt = insns[j]
                if nxt.mnemonic == "lea" and len(nxt.operands) == 2 \
                        and nxt.operands[0].get("name") == "rdx":
                    name_addr = nxt.operands[1].get("rip_target")
                    if name_addr is not None:
                        noff = binary.addr_to_offset(name_addr)
                        if noff is not None and data[noff:noff + 1] == b"\x00":
                            after = max(i, j)
                            if any(k.mnemonic == "call"
                                   for k in insns[after + 1:after + 5]):
                                return target
    return None
