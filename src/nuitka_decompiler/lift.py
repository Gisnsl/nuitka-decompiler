"""Pattern lifting: disassemble functions and record Python-relevant events.

Pure stdlib, no optional dependency: x86-64/x86-32 use the built-in
:mod:`nuitka_decompiler.x86decode` decoder and arm64/arm32 use the
built-in :mod:`nuitka_decompiler.armdecode` pattern decoder.  An
architecture (or ARM endianness) those decoders do not cover returns
an honest ``available: False`` with the reason, never fabricated
events and never an install hint -- there is nothing to install.

Events recorded per function:

- ``call``       direct call, resolved through the PLT map / function
                 table when possible (CPython API and Nuitka helper
                 names therefore appear verbatim); indirect calls
                 through a known PLT/IAT/GOT slot resolve to that
                 import name, other indirect calls are reported with
                 their operand and no invented target.
- ``string_ref`` RIP-relative / absolute (x86) or ADRP+ADD/LDR /
                 literal-pool (ARM) reference into a known string or
                 the constants blob/section.
- ``branch``     conditional / unconditional direct branch.
- ``return``     return instruction.

``python_hints`` are *candidates only*, each tied to a concrete call
event (e.g. a ``PyNumber_Add`` call suggests an ``a + b`` expression).
They are labelled as candidates and never presented as recovered source.
"""

from __future__ import annotations

__all__ = ["lift_functions"]

_MAX_FUNCTIONS = 4000
_MAX_EVENTS_PER_FUNCTION = 1000
_MAX_FUNC_BYTES = 256 * 1024
_MAX_HINTS = 64

# CPython API / Nuitka helper name -> candidate Python construct.
# Only emitted when a call to that exact name was observed.
_HINTS = {
    "PyNumber_Add": "candidate: binary '+' expression (PyNumber_Add)",
    "PyNumber_Subtract": "candidate: binary '-' expression (PyNumber_Subtract)",
    "PyNumber_Multiply": "candidate: binary '*' expression (PyNumber_Multiply)",
    "PyNumber_TrueDivide": "candidate: binary '/' expression (PyNumber_TrueDivide)",
    "PyNumber_FloorDivide": "candidate: binary '//' expression (PyNumber_FloorDivide)",
    "PyNumber_Remainder": "candidate: binary '%' expression (PyNumber_Remainder)",
    "PyNumber_Power": "candidate: binary '**' expression (PyNumber_Power)",
    "PyNumber_InPlaceAdd": "candidate: '+=' augmented assignment (PyNumber_InPlaceAdd)",
    "PyNumber_InPlaceSubtract": "candidate: '-=' augmented assignment (PyNumber_InPlaceSubtract)",
    "PyNumber_InPlaceMultiply": "candidate: '*=' augmented assignment (PyNumber_InPlaceMultiply)",
    "PyNumber_Negative": "candidate: unary '-' expression (PyNumber_Negative)",
    "PyNumber_Positive": "candidate: unary '+' expression (PyNumber_Positive)",
    "PyObject_RichCompare": "candidate: comparison expression (PyObject_RichCompare)",
    "PyObject_RichCompareBool": "candidate: comparison expression (PyObject_RichCompareBool)",
    "PyObject_GetAttr": "candidate: attribute access 'obj.attr' (PyObject_GetAttr)",
    "PyObject_GetAttrString": "candidate: attribute access 'obj.attr' (PyObject_GetAttrString)",
    "PyObject_SetAttr": "candidate: attribute assignment 'obj.attr = ...' (PyObject_SetAttr)",
    "PyObject_SetAttrString": "candidate: attribute assignment 'obj.attr = ...' (PyObject_SetAttrString)",
    "PyObject_GetItem": "candidate: subscript 'obj[key]' (PyObject_GetItem)",
    "PyObject_SetItem": "candidate: subscript assignment 'obj[key] = ...' (PyObject_SetItem)",
    "PyObject_Call": "candidate: function call (PyObject_Call)",
    "PyObject_CallObject": "candidate: function call (PyObject_CallObject)",
    "PyObject_CallFunction": "candidate: function call (PyObject_CallFunction)",
    "PyObject_CallMethod": "candidate: method call 'obj.method(...)' (PyObject_CallMethod)",
    "PyObject_CallMethodObjArgs": "candidate: method call 'obj.method(...)' (PyObject_CallMethodObjArgs)",
    "PyList_Append": "candidate: 'list.append(...)' (PyList_Append)",
    "PyList_New": "candidate: list literal / list() (PyList_New)",
    "PyTuple_New": "candidate: tuple construction (PyTuple_New)",
    "PyDict_New": "candidate: dict literal / dict() (PyDict_New)",
    "PySet_New": "candidate: set construction (PySet_New)",
    "PyIter_Next": "candidate: iteration step, e.g. 'for' loop (PyIter_Next)",
    "PyObject_GetIter": "candidate: iteration start, e.g. 'for' loop (PyObject_GetIter)",
    "PyImport_ImportModule": "candidate: 'import ...' statement (PyImport_ImportModule)",
    "PyImport_Import": "candidate: 'import ...' statement (PyImport_Import)",
    "PyErr_SetString": "candidate: 'raise ...' statement (PyErr_SetString)",
    "PyErr_SetObject": "candidate: 'raise ...' statement (PyErr_SetObject)",
    "PyUnicode_FromFormat": "candidate: string formatting / f-string (PyUnicode_FromFormat)",
    "PyUnicode_Join": "candidate: 'str.join(...)' (PyUnicode_Join)",
    "PyLong_FromSsize_t": "candidate: integer literal/value (PyLong_FromSsize_t)",
    "PyFloat_FromDouble": "candidate: float literal/value (PyFloat_FromDouble)",
    "PyBool_FromLong": "candidate: boolean value (PyBool_FromLong)",
    "PyObject_Str": "candidate: 'str(...)' call (PyObject_Str)",
    "PyObject_Repr": "candidate: 'repr(...)' call (PyObject_Repr)",
    "PyObject_IsTrue": "candidate: truthiness test in condition (PyObject_IsTrue)",
    "PyObject_Not": "candidate: 'not ...' expression (PyObject_Not)",
    # Nuitka runtime helpers (present by name only in unstripped builds).
    "LOOKUP_ATTRIBUTE": "candidate: attribute access 'obj.attr' (LOOKUP_ATTRIBUTE)",
    "SET_ATTRIBUTE": "candidate: attribute assignment 'obj.attr = ...' (SET_ATTRIBUTE)",
    "CALL_FUNCTION": "candidate: function call (CALL_FUNCTION)",
    "CALL_FUNCTION_NO_ARGS": "candidate: function call with no args (CALL_FUNCTION_NO_ARGS)",
    "CALL_FUNCTION_WITH_SINGLE_ARG": "candidate: function call with one arg (CALL_FUNCTION_WITH_SINGLE_ARG)",
    "CALL_FUNCTION_WITH_POS_ARGS": "candidate: function call with positional args (CALL_FUNCTION_WITH_POS_ARGS)",
    "CALL_METHOD_NO_ARGS": "candidate: method call with no args (CALL_METHOD_NO_ARGS)",
    "CALL_METHOD_WITH_SINGLE_ARG": "candidate: method call with one arg (CALL_METHOD_WITH_SINGLE_ARG)",
    "IMPORT_COMPILED_MODULE": "candidate: 'import ...' of a compiled module (IMPORT_COMPILED_MODULE)",
    "IMPORT_MODULE_FIXED": "candidate: 'import ...' statement (IMPORT_MODULE_FIXED)",
    "MAKE_FUNCTION_FRAME": "candidate: function definition (MAKE_FUNCTION_FRAME)",
    "MAKE_MODULE_FRAME": "candidate: module body frame (MAKE_MODULE_FRAME)",
    "LOAD_MODULE_CONSTANTS_BLOB": "candidate: module constants load (LOAD_MODULE_CONSTANTS_BLOB)",
    "DICT_SET_ITEM": "candidate: dict item assignment (DICT_SET_ITEM)",
    "DICT_GET_ITEM_WITH_ERROR": "candidate: dict subscript (DICT_GET_ITEM_WITH_ERROR)",
    "LIST_APPEND": "candidate: 'list.append(...)' (LIST_APPEND)",
    "PRINT_ITEM_TO": "candidate: 'print(...)' (PRINT_ITEM_TO)",
    "PRINT_NEW_LINE_TO": "candidate: 'print()' newline (PRINT_NEW_LINE_TO)",
}

_HINT_PREFIXES = (
    ("BINARY_OPERATION_ADD", "candidate: binary '+' expression"),
    ("BINARY_OPERATION_SUB", "candidate: binary '-' expression"),
    ("BINARY_OPERATION_MULT", "candidate: binary '*' expression"),
    ("BINARY_OPERATION_TRUEDIV", "candidate: binary '/' expression"),
    ("BINARY_OPERATION_FLOORDIV", "candidate: binary '//' expression"),
    ("BINARY_OPERATION_MOD", "candidate: binary '%' expression"),
    ("BINARY_OPERATION_POW", "candidate: binary '**' expression"),
    ("INPLACE_OPERATION_ADD", "candidate: '+=' augmented assignment"),
    ("INPLACE_OPERATION_SUB", "candidate: '-=' augmented assignment"),
    ("INPLACE_OPERATION_MULT", "candidate: '*=' augmented assignment"),
    ("CALL_FUNCTION_WITH_ARGS", "candidate: function call with args"),
    ("CALL_FUNCTION_WITH_KW", "candidate: function call with keyword args"),
    ("IMPORT_HARD_", "candidate: hard import of a stdlib module"),
    ("MAKE_LIST", "candidate: list literal"),
    ("MAKE_TUPLE", "candidate: tuple literal"),
    ("MAKE_DICT", "candidate: dict literal"),
    ("MAKE_SET", "candidate: set literal"),
    ("MAKE_FUNCTION_", "candidate: function definition"),
    ("COMPARE_", "candidate: comparison expression"),
)


def _hint_for(name: str) -> str | None:
    if name in _HINTS:
        return _HINTS[name]
    for prefix, hint in _HINT_PREFIXES:
        if name.startswith(prefix):
            return "%s (%s)" % (hint, name)
    return None


def _addr_to_offset(sections: list[dict], addr: int) -> int | None:
    # A section/segment may legitimately start at address 0 (ELF
    # without section headers, where the load segment covers the
    # file from vaddr 0); only an empty range excludes it.
    for s in sections or []:
        start = s.get("address", 0)
        size = s.get("size", 0)
        if size and start <= addr < start + size:
            return s.get("offset", 0) + (addr - start)
    return None


def _constants_ranges(constants_sections) -> list[tuple[int, int, str]]:
    """Normalise the optional constants-section description.

    Accepts dicts with address/size[/name] (the native section shape) or
    (address, size) / (address, size, name) tuples.
    """
    ranges = []
    for item in constants_sections or []:
        try:
            if isinstance(item, dict):
                addr = int(item.get("address", 0))
                size = int(item.get("size", 0))
                name = str(item.get("name") or "constants")
            else:
                addr, size = int(item[0]), int(item[1])
                name = str(item[2]) if len(item) > 2 else "constants"
        except (TypeError, ValueError, IndexError, KeyError):
            continue
        if addr and size > 0:
            ranges.append((addr, addr + size, name))
    return ranges



# Historical arch spellings (detect.py) -> built-in decoder family.
_X86_ARCHES = ("x86_64", "x86")
_ARM64_ARCHES = ("arm64", "aarch64", "arm64ec", "arm64x")
_ARM32_ARCHES = ("arm", "armv7", "arm32", "thumb")


def _hints_from_events(events: list[dict]) -> list[str]:
    """Candidate Python hints tied to observed call events, in order."""
    hints: list[str] = []
    seen: set[str] = set()
    for event in events:
        if event.get("kind") != "call":
            continue
        hint = _hint_for(event.get("target") or "")
        if hint and hint not in seen and len(hints) < _MAX_HINTS:
            seen.add(hint)
            hints.append(hint)
    return hints


def lift_functions(path, data: bytes, fmt: dict, native_info: dict,
                   constants_sections: list | None = None) -> dict:
    """Disassemble known functions and lift Python-relevant events.

    ``path`` is informational.  Returns ``{"available", "reason",
    "functions": [{"name", "address", "events", "python_hints"}]}``.

    Built-in decoders only: x86-64/x86-32 via ``x86decode``,
    arm64/arm32 (ARM + Thumb) via ``armdecode``.  Anything else --
    including big-endian ARM, which the built-in ARM decoder does not
    read -- is ``available: False`` with that limit stated plainly.
    """
    fmt = fmt or {}
    native_info = native_info or {}
    arch = fmt.get("arch", "unknown")
    bits = fmt.get("bits", 0)
    endian = fmt.get("endian", "little")

    if arch in _ARM64_ARCHES or arch in _ARM32_ARCHES:
        if endian == "big":
            return {"available": False,
                    "reason": "built-in ARM decoder is little-endian "
                              "only; big-endian %s code is not lifted"
                              % arch,
                    "functions": []}
        from .armdecode import lift_arch_functions

        blob = None
        ranges = _constants_ranges(constants_sections)
        if ranges:
            start, end, _name = ranges[0]
            blob = {"address": start, "size": end - start}
        result = lift_arch_functions(path, data, fmt, native_info,
                                     constants_blob=blob)
        if result.get("available"):
            # armdecode records events only; hints are this module's
            # table, derived from the call targets it resolved.
            for func in result.get("functions") or []:
                func["python_hints"] = _hints_from_events(
                    func.get("events") or [])
            total = len(native_info.get("functions") or [])
            if total > _MAX_FUNCTIONS and not result.get("reason"):
                result["reason"] = (
                    "function list truncated to %d of %d for lifting"
                    % (_MAX_FUNCTIONS, total))
        return result

    if arch not in _X86_ARCHES:
        return {"available": False,
                "reason": "no built-in disassembly support for arch %r "
                          "(built-in decoders cover x86-64, x86-32, "
                          "arm64 and arm32)" % arch,
                "functions": []}
    if bits not in (32, 64):
        bits = 64 if arch == "x86_64" else 32

    sections = native_info.get("sections") or []
    functions = native_info.get("functions") or []
    plt = {}
    for addr, name in (native_info.get("plt") or {}).items():
        try:
            plt[int(addr)] = str(name)
        except (TypeError, ValueError):
            continue
    iat = {}
    for addr, name in (native_info.get("iat") or {}).items():
        try:
            iat[int(addr)] = str(name)
        except (TypeError, ValueError):
            continue
    func_names = {f["address"]: f["name"] for f in functions
                  if f.get("address")}
    strings_by_addr = {}
    for s in native_info.get("strings") or []:
        strings_by_addr.setdefault(s["address"], s["value"])
    const_ranges = _constants_ranges(constants_sections)
    if not const_ranges:
        # The pipeline's constants sections carry file offsets, not
        # addresses; the native constants blob carries both.
        blob = native_info.get("constants_blob") or {}
        try:
            blob_addr = int(blob.get("address") or 0)
            blob_size = int(blob.get("size") or 0)
        except (TypeError, ValueError, AttributeError):
            blob_addr = blob_size = 0
        if blob_addr and blob_size > 0:
            const_ranges = [(blob_addr, blob_addr + blob_size,
                             "constants blob")]

    def describe_ref(addr: int) -> str | None:
        if addr in strings_by_addr:
            return "string %r" % strings_by_addr[addr][:120]
        for start, end, name in const_ranges:
            if start <= addr < end:
                return "constants section %s+0x%x" % (name, addr - start)
        return None

    out_functions = []
    unknown_insns = 0
    truncated = len(functions) > _MAX_FUNCTIONS
    for func in functions[:_MAX_FUNCTIONS]:
        if func.get("source") == "plt":
            continue  # import stub, not a body worth lifting
        addr = func.get("address", 0)
        size = func.get("size", 0) or 0
        if not addr or size <= 0:
            continue
        offset = _addr_to_offset(sections, addr)
        if offset is None or offset >= len(data):
            continue
        blob = data[offset:offset + min(size, _MAX_FUNC_BYTES)]
        if not blob:
            continue

        events: list[dict] = []
        hints: list[str] = []
        seen_hints: set[str] = set()

        def add_event(kind: str, target: str, detail: str) -> None:
            if len(events) < _MAX_EVENTS_PER_FUNCTION:
                events.append({"kind": kind, "target": target,
                               "detail": detail})

        def add_hint(name: str) -> None:
            # Scanned over every call, not only the capped event list.
            hint = _hint_for(name)
            if hint and hint not in seen_hints and len(hints) < _MAX_HINTS:
                seen_hints.add(hint)
                hints.append(hint)

        unknown_insns += _lift_x86(blob, addr, bits, plt, iat,
                                   func_names, describe_ref, add_event,
                                   add_hint)
        out_functions.append({
            "name": func.get("name") or "sub_%x" % addr,
            "address": addr,
            "events": events,
            "python_hints": hints,
        })

    notes = []
    if truncated:
        notes.append("function list truncated to %d of %d for lifting"
                     % (_MAX_FUNCTIONS, len(functions)))
    if unknown_insns:
        notes.append("%d unknown instruction byte(s) skipped by the "
                     "built-in x86 decoder" % unknown_insns)
    return {"available": True,
            "reason": "; ".join(notes) or None,
            "functions": out_functions}


def _resolve_call(target_addr: int, plt: dict, func_names: dict) -> str:
    if target_addr in plt:
        return plt[target_addr]
    if target_addr in func_names:
        return func_names[target_addr]
    return "sub_%x" % target_addr


def _fmt_operand(op: dict) -> str:
    kind = op.get("kind")
    if kind == "reg":
        return op.get("name", "?")
    if kind == "imm":
        return "0x%x" % op.get("value", 0)
    if kind == "mem":
        if op.get("rip_target") is not None:
            return "[0x%x]" % op["rip_target"]
        parts = []
        if op.get("base"):
            parts.append(op["base"])
        if op.get("index"):
            parts.append("%s*%d" % (op["index"], op.get("scale", 1)))
        if op.get("disp") or not parts:
            parts.append("%+#x" % op.get("disp", 0))
        return "[" + "+".join(parts) + "]"
    return "?"


def _lift_x86(blob, base, bits, plt, iat, func_names, describe_ref,
              add_event, add_hint) -> int:
    """Lift one x86-64/x86-32 function; returns unknown-byte count."""
    from .x86decode import decode

    unknown = 0
    # Register -> known absolute address (x86-32 PIC: ``call next;
    # pop reg; add reg, imm`` materialises the GOT base, later
    # ``lea reg, [base+disp]`` references strings/constants; x86-64:
    # ``lea reg, [rip+disp]`` then ``[reg+disp]``).  Stack slots
    # ``[ebp/rbp+disp]`` carry the base across the prologue.  A
    # reference is only reported when it lands exactly on a known
    # string / constants range, so a stale value cannot invent one.
    known: dict[str, int] = {}
    slots: dict[int, int] = {}
    prev = None
    for insn in decode(blob, base, max_insns=_MAX_FUNC_BYTES, bits=bits):
        if insn.unknown:
            unknown += 1
            prev = None
            continue
        mnemonic = insn.mnemonic
        where = "0x%x" % insn.addr
        ops = insn.operands
        op_str = ", ".join(_fmt_operand(o) for o in ops)
        first = ops[0] if ops else {}

        if mnemonic == "call":
            if first.get("kind") == "imm":
                target_addr = first["value"]
                name = _resolve_call(target_addr, plt, func_names)
                add_event("call", name,
                          "%s: call 0x%x" % (where, target_addr))
                add_hint(name)
            elif first.get("kind") == "mem" \
                    and first.get("rip_target") in iat:
                slot = first["rip_target"]
                add_event("call", iat[slot],
                          "%s: call [0x%x] (IAT)" % (where, slot))
                add_hint(iat[slot])
            elif first.get("kind") == "mem" \
                    and first.get("rip_target") in plt:
                slot = first["rip_target"]
                add_event("call", plt[slot],
                          "%s: call [0x%x] (PLT)" % (where, slot))
                add_hint(plt[slot])
            else:
                add_event("call", "",
                          "%s: indirect call %s" % (where, op_str))
        elif mnemonic == "jmp":
            if first.get("kind") == "imm":
                target_addr = first["value"]
                if target_addr in plt:  # tail call through PLT
                    add_event("call", plt[target_addr],
                              "%s: tail call (jmp) 0x%x"
                              % (where, target_addr))
                    add_hint(plt[target_addr])
                else:
                    add_event("branch", "0x%x" % target_addr,
                              "%s: jmp 0x%x" % (where, target_addr))
            elif first.get("kind") == "mem" \
                    and first.get("rip_target") in iat:
                slot = first["rip_target"]
                add_event("call", iat[slot],
                          "%s: tail call (jmp [0x%x], IAT)"
                          % (where, slot))
                add_hint(iat[slot])
            elif first.get("kind") == "mem" \
                    and first.get("rip_target") in plt:
                slot = first["rip_target"]
                add_event("call", plt[slot],
                          "%s: tail call (jmp [0x%x], PLT)"
                          % (where, slot))
                add_hint(plt[slot])
            else:
                add_event("branch", "",
                          "%s: indirect jmp %s" % (where, op_str))
        elif mnemonic.startswith("j") or mnemonic in (
                "loop", "loope", "loopne"):
            if first.get("kind") == "imm":
                add_event("branch", "0x%x" % first["value"],
                          "%s: %s 0x%x" % (where, mnemonic, first["value"]))
            else:
                add_event("branch", "",
                          "%s: %s %s" % (where, mnemonic, op_str))
        elif mnemonic.startswith("ret"):
            add_event("return", "", "%s: %s" % (where, mnemonic))

        # Reference into a known string / constants blob: RIP-relative
        # or absolute memory operand, an immediate address (the
        # x86-32 form, e.g. ``mov eax, offset str`` / ``push offset``),
        # or ``[known_base+disp]`` (PIC/GOT-relative).
        if mnemonic not in ("call", "jmp") \
                and not mnemonic.startswith("j"):
            for op in ops:
                ref = None
                if op.get("kind") == "mem" \
                        and op.get("rip_target") is not None:
                    ref = op["rip_target"]
                elif op.get("kind") == "mem" and not op.get("index") \
                        and op.get("base") in known:
                    ref = known[op["base"]] + op.get("disp", 0)
                elif op.get("kind") == "imm":
                    ref = op["value"]
                if ref is None:
                    continue
                described = describe_ref(ref)
                if described:
                    add_event("string_ref", described,
                              "%s: %s %s -> 0x%x"
                              % (where, mnemonic, op_str, ref))
                    break

        # --- known-address tracking (see above) -------------------
        dst = first.get("name") if first.get("kind") == "reg" else None
        src = ops[1] if len(ops) > 1 else {}
        if mnemonic == "pop" and dst and prev is not None \
                and prev.mnemonic == "call" and prev.operands \
                and prev.operands[0].get("kind") == "imm" \
                and prev.operands[0]["value"] == prev.end:
            known[dst] = prev.end  # call-next/pop: return address
        elif mnemonic in ("add", "sub") and dst in known \
                and src.get("kind") == "imm":
            known[dst] += src["value"] if mnemonic == "add" \
                else -src["value"]
        elif mnemonic == "lea" and dst and src.get("kind") == "mem":
            if src.get("rip_target") is not None:
                known[dst] = src["rip_target"]
            elif not src.get("index") and src.get("base") in known:
                known[dst] = known[src["base"]] + src.get("disp", 0)
            else:
                known.pop(dst, None)
        elif mnemonic == "mov" and dst and src.get("kind") == "reg" \
                and src.get("name") in known:
            known[dst] = known[src["name"]]
        elif mnemonic == "mov" and dst and src.get("kind") == "imm":
            known[dst] = src["value"]
        elif mnemonic == "mov" and dst and src.get("kind") == "mem" \
                and src.get("base") in ("ebp", "rbp") \
                and not src.get("index") \
                and src.get("disp", 0) in slots:
            known[dst] = slots[src["disp"]]
        elif mnemonic == "mov" and first.get("kind") == "mem" \
                and first.get("base") in ("ebp", "rbp") \
                and not first.get("index") \
                and src.get("kind") == "reg" \
                and src.get("name") in known:
            slots[first.get("disp", 0)] = known[src["name"]]
        elif mnemonic == "call":
            for reg in ("eax", "ecx", "edx", "rax", "rcx", "rdx",
                        "r8", "r9", "r10", "r11"):
                known.pop(reg, None)
        elif dst and mnemonic in (
                "mov", "movzx", "movsx", "pop", "xor", "and", "or",
                "imul", "shl", "shr", "sar", "inc", "dec", "neg",
                "not", "add", "sub"):
            known.pop(dst, None)
        prev = insn
    return unknown
