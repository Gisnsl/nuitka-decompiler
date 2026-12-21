"""Reconstruct readable Python source from recovered constants and code records.

Honesty rules enforced here:

* Nothing is presented as the original source.  Every module carries a
  header stating it was recovered, with a heuristic confidence score.
* A function/class body is emitted only from lifted ``python_hints`` that
  actually parse as Python; otherwise the body is an explicit
  ``raise NotImplementedError`` with a "body not recovered" comment.
* Module-level constants whose variable name is not proven are grouped in
  ``_RECOVERED_CONSTANTS`` instead of being assigned invented names.
* Imports are tiered by evidence: a name in the module-body constant
  sequence (and used in recovered bodies) is emitted as code with its
  confidence; a mere string-constant match is a commented-out candidate
  so a wrong guess cannot break module loading.
* Module statement order, literal assignments, parameter defaults and
  class-base markers are read from the module-body constant sequence
  after the <module> record and labelled heuristic.
* Nested functions are hoisted to module level with an explicit note;
  they are never grouped into an invented class.
* Output always passes ``py_compile``: literals go through ``repr`` (or a
  recursive literal renderer) and identifiers are sanitised.

Only general rules are used; nothing is specialised to any fixture.
Standard library only.
"""

from __future__ import annotations

import ast
import builtins
import keyword
import math
import os
import re
import sys
import textwrap

__all__ = ["reconstruct_modules"]

_MAX_CONFIDENCE = 0.95  # never claim certainty

try:
    _STDLIB_MODULES = frozenset(sys.stdlib_module_names)
except AttributeError:  # Python 3.9: no stdlib_module_names
    def _stdlib_names_from_paths():
        """Top-level module names of this interpreter's stdlib.

        Python 3.9 has no ``sys.stdlib_module_names``; without a set
        here every stdlib import stayed unrecognised, so candidate
        imports were never emitted.  Builtins plus the stdlib and
        lib-dynload directories give the same answer without a
        dependency or a maintained list.
        """
        names = set(sys.builtin_module_names)
        try:
            import pkgutil
            import sysconfig

            paths = sysconfig.get_paths()
            dirs = [paths.get("stdlib"), paths.get("platstdlib")]
            dirs.append(os.path.join(paths.get("platstdlib") or "",
                                     "lib-dynload"))
            for directory in dirs:
                if directory and os.path.isdir(directory):
                    for _finder, name, _ispkg in pkgutil.iter_modules(
                            [directory]):
                        names.add(name)
        except Exception:
            pass
        return frozenset(names)

    _STDLIB_MODULES = _stdlib_names_from_paths()

_IDENT_RE = re.compile(r"^[^\d\W]\w*$", re.UNICODE)
_DOTTED_RE = re.compile(r"^[^\d\W]\w*(\.[^\d\W]\w*)*$", re.UNICODE)


# --------------------------------------------------------------------------
# Defensive field access (inputs come from sibling modules; shapes may vary)
# --------------------------------------------------------------------------

def _get(obj, *names, default=None):
    """Read the first present field from a dict or an object."""
    for name in names:
        if isinstance(obj, dict):
            if name in obj and obj[name] is not None:
                return obj[name]
        elif obj is not None and hasattr(obj, name):
            value = getattr(obj, name)
            if value is not None:
                return value
    return default


def _is_code_record(value) -> bool:
    if isinstance(value, dict):
        return bool(value.get("kind")) and bool(value.get("name")) and (
            "arg_names" in value or "qualname" in value or "line" in value
        )
    cls = type(value).__name__
    if cls == "CodeRecord":
        return True
    return (
        hasattr(value, "name")
        and hasattr(value, "kind")
        and (hasattr(value, "arg_names") or hasattr(value, "qualname"))
    )


_UNKNOWN_MARKER_KEYS = frozenset({
    "unknown", "kind", "tag", "raw", "reason", "description",
    "detail", "type_name",
})


def _is_unknown_constant(value) -> bool:
    """True only for a genuine unknown-constant marker.

    Real unknown constants arrive as ``UnknownConstant`` objects
    (tag/raw/reason).  A dict form is accepted only when it is
    exactly a marker: every key is a marker field and the marker
    itself is ``unknown is True`` or ``kind == "unknown"``.  A user
    dict that merely contains an ``"unknown"`` key with a message
    value, or a ``"kind"`` key among other entries (error-message
    catalogues, payloads), is a literal constant and must be
    emitted, not hidden.
    """
    if isinstance(value, dict):
        if not value or not set(value) <= _UNKNOWN_MARKER_KEYS:
            return False
        return value.get("unknown") is True \
            or value.get("kind") == "unknown"
    cls = type(value).__name__
    if "Unknown" in cls:
        return True
    # An object marker must carry the unknown flag itself, not
    # merely an attribute that happens to be named ``unknown``
    # with a payload value.
    return getattr(value, "unknown", False) is True


def _describe_unknown(value) -> str:
    detail = _get(value, "description", "detail", "reason", "tag", "type_name")
    if detail:
        return f"unknown constant ({detail})"
    return f"unknown constant of type {type(value).__name__}"


# --------------------------------------------------------------------------
# Identifiers and literals
# --------------------------------------------------------------------------

def _sanitize_identifier(name, fallback: str) -> tuple[str, bool]:
    """Return (valid_identifier, was_changed)."""
    if not isinstance(name, str) or not name:
        return fallback, True
    cleaned = re.sub(r"\W", "_", name, flags=re.UNICODE)
    if cleaned and cleaned[0].isdigit():
        cleaned = "_" + cleaned
    if not cleaned or cleaned.strip("_") == "":
        # e.g. "<lambda>" -> "_lambda_"; keep it if it has letters.
        if not any(ch.isalpha() for ch in cleaned):
            return fallback, True
    if keyword.iskeyword(cleaned):
        cleaned = cleaned + "_"
    if not cleaned.isidentifier():
        return fallback, True
    return cleaned, cleaned != name


def _literal(value, depth: int = 0) -> str | None:
    """Render a value as a Python literal, or None if not safely literal."""
    if depth > 12:
        return None
    if value is None or value is True or value is False:
        return repr(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "float('nan')"
        if math.isinf(value):
            return "float('inf')" if value > 0 else "float('-inf')"
        return repr(value)
    if isinstance(value, (int, complex, str, bytes)):
        return repr(value)
    if isinstance(value, (list, tuple)):
        parts = [_literal(v, depth + 1) for v in value]
        if any(p is None for p in parts):
            return None
        if isinstance(value, tuple):
            if len(parts) == 1:
                return f"({parts[0]},)"
            return "(" + ", ".join(parts) + ")"
        return "[" + ", ".join(parts) + "]"
    if isinstance(value, (set, frozenset)):
        if not value:
            return "frozenset()" if isinstance(value, frozenset) else "set()"
        parts = [_literal(v, depth + 1) for v in value]
        if any(p is None for p in parts):
            return None
        inner = "{" + ", ".join(sorted(parts)) + "}"
        return f"frozenset({inner})" if isinstance(value, frozenset) else inner
    if isinstance(value, dict):
        items = []
        for k, v in value.items():
            kr, vr = _literal(k, depth + 1), _literal(v, depth + 1)
            if kr is None or vr is None:
                return None
            items.append(f"{kr}: {vr}")
        return "{" + ", ".join(items) + "}"
    return None


def _is_sentence_like(text: str) -> bool:
    """Heuristic for docstring candidates: prose, not an identifier/format."""
    if not isinstance(text, str) or len(text) < 8:
        return False
    if " " not in text.strip():
        return False
    if "{" in text or "}" in text or "%" in text:
        return False
    if _IDENT_RE.match(text.strip()):
        return False
    return True


# --------------------------------------------------------------------------
# Lifted hints
# --------------------------------------------------------------------------

def _hint_index(lifted) -> dict[str, list[list[str]]]:
    """Map function name/qualname -> list of hint-blocks (for ambiguity)."""
    index: dict[str, list[list[str]]] = {}
    if not isinstance(lifted, dict) or not lifted.get("available", True):
        # Still index hints if present even if 'available' is missing/False
        # only when functions are actually supplied.
        if not isinstance(lifted, dict) or not lifted.get("functions"):
            return index
    for fn in lifted.get("functions") or []:
        name = _get(fn, "name", "qualname")
        hints = _get(fn, "python_hints", "hints", default=[]) or []
        hints = [h for h in hints if isinstance(h, str) and h.strip()]
        if not name or not hints:
            continue
        index.setdefault(str(name), []).append(hints)
        qualname = _get(fn, "qualname")
        if qualname and str(qualname) != str(name):
            index.setdefault(str(qualname), []).append(hints)
    return index


def _lookup_hints(index, name, qualname):
    """Return (hints_or_None, ambiguous_bool). Exact/qualname match only,
    plus a dotted-suffix match for mangled native names."""
    for key in (qualname, name):
        if key and key in index:
            blocks = index[key]
            if len(blocks) == 1:
                return blocks[0], False
            return None, True
    if name:
        suffix = "." + name
        matches = [b for k, blocks in index.items()
                   if k.endswith(suffix) for b in blocks]
        if len(matches) == 1:
            return matches[0], False
        if len(matches) > 1:
            return None, True
    return None, False


def _hints_as_body(hints: list[str]) -> list[str] | None:
    """Return hint lines if the joined block parses as Python, else None."""
    block = textwrap.dedent("\n".join(h.rstrip() for h in hints)).strip("\n")
    if not block.strip():
        return None
    try:
        tree = ast.parse(block)
    except SyntaxError:
        return None
    if not tree.body:
        return None
    # A lone string/number expression is a description, not a body.
    if len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr) and isinstance(
        tree.body[0].value, ast.Constant
    ):
        return None
    return block.splitlines()


# --------------------------------------------------------------------------
# Per-module reconstruction
# --------------------------------------------------------------------------

class _Item:
    __slots__ = ("kind", "name", "qualname", "line", "order", "record",
                 "docstring", "docstring_heuristic")

    def __init__(self, record, order):
        self.record = record
        self.order = order
        self.name = str(_get(record, "name", default="") or "")
        self.qualname = str(_get(record, "qualname", default="") or "") or self.name
        raw_kind = str(_get(record, "kind", default="function") or "function").lower()
        if "module" in raw_kind:
            self.kind = "module"
        elif "class" in raw_kind:
            self.kind = "class"
        elif "lambda" in raw_kind or self.name == "<lambda>":
            self.kind = "lambda"
        elif "method" in raw_kind:
            self.kind = "method"
        else:
            self.kind = "function"
        line = _get(record, "line", "lineno", "first_line")
        self.line = line if isinstance(line, int) and line > 0 else None
        self.docstring = _get(record, "docstring", "doc")
        if not isinstance(self.docstring, str) or not self.docstring.strip():
            self.docstring = None
        self.docstring_heuristic = False


def _arg_list(record, unknowns: list[str], owner: str,
              defaults=None, defaults_rendered=None,
              kwdefaults_rendered=None) -> tuple[str, list[str]]:
    raw = _get(record, "arg_names", "args", "parameters", default=[]) or []
    notes: list[str] = []
    names: list[str] = []
    seen: set[str] = set()
    if isinstance(raw, (list, tuple)):
        for entry in raw:
            # Tolerate (name, default) pairs / dicts defensively.
            if isinstance(entry, (list, tuple)) and entry:
                entry = entry[0]
            elif isinstance(entry, dict):
                entry = entry.get("name", "")
            ident, changed = _sanitize_identifier(
                entry if isinstance(entry, str) else "",
                f"arg_{len(names) + 1}",
            )
            if changed:
                notes.append(f"argument name {entry!r} sanitised to {ident!r}")
            base, n = ident, 2
            while ident in seen:
                ident = f"{base}_{n}"
                n += 1
            seen.add(ident)
            names.append(ident)
    # Nuitka code records carry every variable name (arguments first,
    # then locals) plus explicit counts.  Slice the real signature out
    # and report the recovered local names instead of inventing
    # parameters that never existed.  Variable-name order follows
    # CPython: positional, keyword-only, *args, **kwargs, then locals.
    flag_names = _get(record, "flag_names")
    flags = set()
    if isinstance(flag_names, (list, tuple, set)):
        flags = {str(f) for f in flag_names}
    arg_count = _get(record, "arg_count")
    kw_only = _get(record, "kw_only_count") or 0
    pos_only = _get(record, "pos_only_count") or 0
    if isinstance(arg_count, int) and 0 <= arg_count <= len(names):
        params = names[:arg_count]
        rest = names[arg_count:]
        kw_params = rest[:kw_only] \
            if isinstance(kw_only, int) and kw_only > 0 else []
        rest = rest[len(kw_params):]
        vararg = None
        kwarg = None
        if "varargs" in flags and rest:
            vararg, rest = rest[0], rest[1:]
        if "varkeywords" in flags and rest:
            kwarg, rest = rest[0], rest[1:]
        locals_ = rest
        # Defaults paired from the module-body constant sequence apply
        # to the last positional parameters (heuristic, labelled by
        # the caller in unknowns).
        default_map: dict[int, str] = {}
        if defaults_rendered:
            # Defaults proven by the function-creation call in the
            # recovered body of the enclosing scope; they apply to
            # the last positional parameters.
            values = list(defaults_rendered)
            if len(values) > len(params):
                notes.append("creation-call defaults longer than the "
                             "parameter list; defaults not applied")
                unknowns.append(f"{owner}: creation defaults longer "
                                "than parameter list, not applied")
            else:
                for offset, rendered in enumerate(values):
                    default_map[len(params) - len(values)
                                + offset] = rendered
                if default_map:
                    notes.append("parameter defaults from "
                                 "function-creation call")
        elif defaults:
            values = list(defaults)
            if len(values) > len(params):
                notes.append("recovered defaults tuple longer than the "
                             "parameter list; defaults not applied")
                unknowns.append(f"{owner}: defaults tuple longer than "
                                "parameter list, not applied")
            else:
                for offset, value in enumerate(values):
                    rendered = _literal(value)
                    if rendered is None:
                        default_map = {}
                        notes.append("a recovered default value is not a "
                                     "literal; defaults not applied")
                        break
                    default_map[len(params) - len(values) + offset] = rendered
                if default_map:
                    notes.append("parameter defaults paired from "
                                 "module-body constant sequence "
                                 "(heuristic, unverified)")
        parts: list[str] = []
        for idx, param in enumerate(params):
            if idx in default_map:
                parts.append(f"{param}={default_map[idx]}")
            else:
                parts.append(param)
            if isinstance(pos_only, int) and pos_only and idx + 1 == pos_only \
                    and pos_only < len(params):
                parts.append("/")
        if vararg is not None:
            parts.append(f"*{vararg}")
        elif kw_params:
            parts.append("*")
        for kw_param in kw_params:
            if kwdefaults_rendered and kw_param in kwdefaults_rendered:
                parts.append(
                    f"{kw_param}={kwdefaults_rendered[kw_param]}")
            else:
                parts.append(kw_param)
        if kwarg is not None:
            parts.append(f"**{kwarg}")
        signature = ", ".join(parts)
        if locals_:
            notes.append("recovered local variable names: "
                         + ", ".join(locals_))
    else:
        signature = ", ".join(names)
        if not names:
            notes.append("argument names not recovered "
                         "(signature may be incomplete)")
            unknowns.append(f"{owner}: argument names not recovered")
    # ``flags`` in a Nuitka code record is the blob flag word, NOT
    # CPython co_flags; never decode it as async/generator bits.  The
    # decoded ``flag_names`` / ``code_kind`` fields carry the meaning.
    code_kind = _get(record, "code_kind")
    bits: list[str] = []
    if isinstance(code_kind, str) and code_kind not in ("", "normal"):
        bits.append(code_kind)
    if flags:
        bits.extend(sorted(flags))
    elif isinstance(_get(record, "flags"), (list, tuple, set)):
        bits.extend(str(f) for f in _get(record, "flags"))
    if bits:
        notes.append("code record: " + ", ".join(bits))
    return signature, notes


def _function_lines(item: _Item, indent: str, hints_index, unknowns,
                    used_names: set[str], body_entry=None,
                    defaults=None, extra_notes=None,
                    defaults_rendered=None, kwdefaults_rendered=None,
                    decorators=None) -> tuple[list[str], bool]:
    # Emit a def block. Returns (lines, body_recovered).
    owner = item.qualname or item.name
    fallback = "recovered_function"
    ident, changed = _sanitize_identifier(item.name, fallback)
    lines: list[str] = []
    if changed:
        lines.append(f"{indent}# original name: {item.name!r} (sanitised)")
    if item.qualname and item.qualname != item.name:
        lines.append(f"{indent}# qualname: {item.qualname}")
    if item.line:
        lines.append(f"{indent}# original line: {item.line}")
    filename = _get(item.record, "filename", "file")
    if filename:
        lines.append(f"{indent}# original file: {filename}")
    for note in extra_notes or []:
        lines.append(f"{indent}# {note}")
    base, n = ident, 2
    while ident in used_names:
        ident = f"{base}_{n}"
        n += 1
    if ident != base:
        lines.append(f"{indent}# duplicate name in recovered records; renamed")
        unknowns.append(f"{owner}: duplicate definition name, renamed to {ident}")
    used_names.add(ident)

    args, arg_notes = _arg_list(
        item.record, unknowns, owner, defaults=defaults,
        defaults_rendered=defaults_rendered,
        kwdefaults_rendered=kwdefaults_rendered)
    for note in arg_notes:
        lines.append(f"{indent}# {note}")

    body_indent = indent + "    "
    body_block: list[str] = []
    if item.docstring:
        if item.docstring_heuristic:
            body_block.append("# docstring below is a heuristic "
                              "candidate (unverified)")
        body_block.append(repr(item.docstring))

    recovered = False
    # Recovered native body (0.2.0): attributed impl lifted to Python.
    # Complete bodies are emitted as code; partial bodies are emitted
    # as code too, labelled partial, with unknown placeholders routed
    # through __nuitka_unknown__ (defined at module level) so running
    # the reconstruction fails loudly at the unknown, never silently.
    if isinstance(body_entry, dict) and body_entry.get("lines"):
        recovered = bool(body_entry.get("recovered"))
        conf = body_entry.get("confidence", "low")
        if recovered:
            body_block.append("# body recovered from native code "
                              f"(confidence: {conf})")
        else:
            body_block.append("# body partially recovered from "
                              f"native code (confidence: {conf}); unknown "
                              "parts raise via __nuitka_unknown__")
            for unk in (body_entry.get("unknowns") or [])[:6]:
                body_block.append(f"# unknown: {unk}")
            unknowns.append(f"{owner}: body partially recovered")
        body_block.extend(body_entry["lines"])
    else:
        hints, ambiguous = _lookup_hints(hints_index, item.name,
                                         item.qualname)
        body = _hints_as_body(hints) if hints else None
        if body:
            body_block.append("# body reconstructed from lifted hints "
                              "(unverified; not the original source)")
            body_block.extend(body)
            recovered = True
        else:
            if ambiguous:
                unknowns.append(f"{owner}: lifted hints ambiguous "
                                "(multiple matches), not used")
                body_block.append("# lifted hints existed but were "
                                  "ambiguous; not used")
            elif hints:
                unknowns.append(f"{owner}: lifted hints did not parse as "
                                "Python, kept as comments")
                body_block.append("# lifted hints (did not parse as Python):")
                for hint in hints[:20]:
                    for sub in str(hint).splitlines() or [""]:
                        body_block.append(f"#   {sub}")
            body_block.append("# body not recovered")
            body_block.append("raise NotImplementedError("
                              f"{('body not recovered: ' + owner)!r})")
            unknowns.append(f"{owner}: body not recovered")

    # async def is proven by the code record kind, not guessed.  The
    # recovered body is compile-checked in an async context first; if
    # it cannot live there, the plain def is kept and the mismatch is
    # named instead of breaking the whole module.
    code_kind = _get(item.record, "code_kind")
    prefix = ""
    if code_kind in ("coroutine", "asyncgen"):
        probe = f"async def _probe({args}):\n" + "\n".join(
            "    " + ln if ln.strip() else "" for ln in body_block) + "\n"
        try:
            compile(probe, "<async-probe>", "exec")
            prefix = "async "
        except SyntaxError:
            unknowns.append(f"{owner}: code record is {code_kind} but the "
                            "recovered body does not compile as async; "
                            "emitted as plain def")
            lines.append(f"{indent}# code record is {code_kind} but the "
                         "recovered body does not compile as async; "
                         "plain def emitted (named unknown)")
    elif code_kind == "generator" and not any(
            re.search(r"\byield\b", ln) for ln in body_block):
        unknowns.append(f"{owner}: generator code record but no yield "
                        "recovered in body; calling it will not behave "
                        "as a generator")
    for decorator in decorators or []:
        lines.append(f"{indent}@{decorator}")
    lines.append(f"{indent}{prefix}def {ident}({args}):")
    for line in body_block:
        lines.append(body_indent + line if line.strip() else "")
    return lines, recovered


def _decorators_from_bodies(bodies_by_qualname, items, known_names,
                            unknowns):
    """Decorators proven by ``name = deco(name)`` in a recovered body.

    The enclosing scope's recovered body (module, class or parent
    function) contains the decoration assignment when the decorator
    was applied there.  Only that exact shape counts, and every
    name in the decorator expression must be known (defined,
    imported or builtin), so a distorted lift cannot invent a
    decorator that breaks module loading.
    """
    by_name: dict[str, list] = {}
    for item in items:
        by_name.setdefault(item.name, []).append(item)
    decorators: dict[str, list[str]] = {}
    for scope, entry in bodies_by_qualname.items():
        if not isinstance(entry, dict) or not entry.get("lines"):
            continue
        try:
            tree = ast.parse("\n".join(entry["lines"]))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign) \
                    or len(node.targets) != 1 \
                    or not isinstance(node.targets[0], ast.Name) \
                    or not isinstance(node.value, ast.Call) \
                    or len(node.value.args) != 1 \
                    or node.value.keywords \
                    or not isinstance(node.value.args[0], ast.Name) \
                    or node.value.args[0].id != node.targets[0].id:
                continue
            name = node.targets[0].id
            deco = node.value.func
            roots = {n.id for n in ast.walk(deco)
                     if isinstance(n, ast.Name)
                     and isinstance(n.ctx, ast.Load)}
            if name in roots or not roots <= known_names:
                continue
            # Resolve the decorated item in this scope.
            candidates = by_name.get(name, [])
            chosen = None
            for cand in candidates:
                if scope == "<module>" and "." not in cand.qualname:
                    chosen = cand
                    break
                if cand.qualname == f"{scope}.{name}" \
                        or cand.qualname == f"{scope}.<locals>.{name}":
                    chosen = cand
                    break
            if chosen is None and scope == "<module>" \
                    and len(candidates) == 1:
                # Class-body decoration inlined into the module
                # body (e.g. ``name = property(name)``): the method
                # name is unique in the module.
                chosen = candidates[0]
            if chosen is None:
                continue
            text = ast.unparse(deco)
            if text not in decorators.setdefault(chosen.qualname, []):
                decorators[chosen.qualname].append(text)
                unknowns.append(
                    f"{chosen.qualname}: decorator @{text} recovered "
                    f"from decoration assignment in {scope} body")
    return decorators


def _proven_assignments(constants) -> tuple[list[tuple[str, object]], set[int]]:
    """Extract only *explicit* name/value pairings.

    A pairing counts as proven only when the data itself carries both sides
    together: a dict with exactly {"name", "value"} keys, or a 2-tuple/list
    whose first element is an UPPER_SNAKE identifier and which is the sole
    occurrence pattern...  To stay honest the tuple form is NOT trusted on
    its own (it is indistinguishable from ordinary data), so only the
    explicit dict form is used.
    """
    assignments: list[tuple[str, object]] = []
    consumed: set[int] = set()
    for idx, value in enumerate(constants):
        if isinstance(value, dict) and set(value.keys()) == {"name", "value"}:
            name = value.get("name")
            if isinstance(name, str) and _IDENT_RE.match(name) \
                    and not keyword.iskeyword(name) \
                    and _literal(value.get("value")) is not None:
                assignments.append((name, value.get("value")))
                consumed.add(idx)
    return assignments, consumed


# --------------------------------------------------------------------------
# Module-body constant sequence
#
# Measured layout of a compiled module's constants section: per-function
# constant groups first, then the module docstring and filename, then
# the <module> code record, then the module-body constants in the order
# the module body first needs them.  In that tail sequence an import is
# a bare module-name string, a module-level store of a literal is the
# value immediately followed by its name, a def/class statement is
# marked by its name string and/or its code record, a defaults tuple
# sits next to the def/class marker, and class creation with bases
# leaves __prepare__ / __orig_bases__ marker strings.  Everything read
# from this sequence is labelled heuristic: it is strong ordering
# evidence, not the original source.
# --------------------------------------------------------------------------

_CLASS_MACHINERY = frozenset({
    "__qualname__", "__prepare__", "__orig_bases__", "__mro_entries__",
    "<metaclass>",
})


def _is_import_name(text, sibling_modules, module_name) -> bool:
    if not isinstance(text, str) or not _DOTTED_RE.match(text):
        return False
    if text == module_name or keyword.iskeyword(text.split(".")[0]):
        return False
    return text.split(".")[0] in _STDLIB_MODULES or text in sibling_modules


def _body_global_loads(bodies_by_qualname, items_by_qualname):
    """Names loaded (not stored) in recovered bodies, per qualname."""
    loads: dict[str, set[str]] = {}
    for qualname, entry in bodies_by_qualname.items():
        if not isinstance(entry, dict) or not entry.get("lines"):
            continue
        try:
            tree = ast.parse("\n".join(entry["lines"]))
        except SyntaxError:
            continue
        loaded, stored = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Load):
                    loaded.add(node.id)
                else:
                    stored.add(node.id)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.ClassDef)):
                stored.add(node.name)
            elif isinstance(node, ast.arg):
                stored.add(node.arg)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                stored.add(node.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    stored.add((alias.asname or alias.name).split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    stored.add(alias.asname or alias.name)
        item = items_by_qualname.get(qualname)
        if item is not None:
            raw = _get(item.record, "arg_names", default=[]) or []
            stored.update(str(a) for a in raw if isinstance(a, str))
        free = loaded - stored
        if free:
            loads[qualname] = free
    return loads


def _parse_module_region(constants, start, top_items, class_names,
                         init_capacities, sibling_modules, module_name,
                         unknowns, shared_constants=()):
    # Returns dict: events, consumed, defaults, class_docstrings,
    # bases_evidence.  Events are ordered by constant index.
    events: list[dict] = []
    consumed: set[int] = set()
    defaults: dict[str, list] = {}
    class_docstrings: dict[str, str] = {}
    bases_evidence: set[str] = set()
    defined = {item.name: item for item in top_items}
    defined_names = set(defined) | set(class_names)
    qualnames = set()
    pending_prepare = False
    last_class = None
    seen_def_events: set[str] = set()

    def capacity(name):
        if name in class_names:
            return init_capacities.get(name, 0)
        item = defined.get(name)
        if item is None:
            return 0
        count = _get(item.record, "arg_count")
        if isinstance(count, int):
            return count
        raw = _get(item.record, "arg_names", default=[]) or []
        return len(raw)

    def defaults_target(name):
        if name in class_names:
            return f"{name}.__init__"
        return name

    def add_def_event(name, idx):
        nonlocal pending_prepare, last_class
        kind = "class" if name in class_names else "def"
        if name not in seen_def_events:
            seen_def_events.add(name)
            events.append({"pos": idx, "kind": kind, "name": name})
            if kind == "class":
                last_class = name
                if pending_prepare:
                    bases_evidence.add(name)
                    pending_prepare = False
        consumed.add(idx)

    def assignment_name_at(idx):
        # Name string at idx that can be a module-level store target.
        if idx >= len(constants):
            return None
        name = constants[idx]
        if not isinstance(name, str) or not _IDENT_RE.match(name):
            return None
        if keyword.iskeyword(name) or name in defined_names:
            return None
        if name in _CLASS_MACHINERY:
            return None
        if _is_import_name(name, sibling_modules, module_name):
            return None
        return name

    i = start
    while i < len(constants):
        value = constants[i]
        if i in consumed:
            i += 1
            continue
        if _is_code_record(value):
            name = str(_get(value, "name", default="") or "")
            qualname = str(_get(value, "qualname", default="") or "")
            if qualname:
                qualnames.add(qualname)
            if name in defined_names and qualname in ("", name):
                add_def_event(name, i)
            else:
                consumed.add(i)  # method/nested record, accounted elsewhere
            i += 1
            continue
        if isinstance(value, str):
            if value in _CLASS_MACHINERY or \
                    ".__prepare__() must return a mapping" in value:
                consumed.add(i)
                if value == "__prepare__":
                    pending_prepare = True
                elif value == "__orig_bases__" and last_class:
                    bases_evidence.add(last_class)
                i += 1
                continue
            if value in defined_names:
                add_def_event(value, i)
                # Class docstring immediately after the class marker.
                j = i + 1
                if value in class_names and j < len(constants) \
                        and isinstance(constants[j], str) \
                        and _is_sentence_like(constants[j]) \
                        and j not in consumed:
                    class_docstrings[value] = constants[j]
                    consumed.add(j)
                i += 1
                continue
            if "." in value and value.split(".")[0] in defined_names:
                consumed.add(i)  # qualname string of a known item
                i += 1
                continue
            # Class docstring immediately before the class marker.
            nxt = constants[i + 1] if i + 1 < len(constants) else None
            if _is_sentence_like(value) and isinstance(nxt, str) \
                    and nxt in class_names:
                class_docstrings[nxt] = value
                consumed.add(i)
                i += 1
                continue
            # Store name with no value in the sequence: the value
            # was deduplicated into another section (empty/short/
            # repeated literal) or computed (``.encode()``, a list
            # of names), so only the name string remains, followed
            # by the next value/name pair or a def/class marker.
            # Without this, pairing shifts by one and invents
            # assignments like ``x = 'EMPTY'``.  The name is emitted
            # with a named missing value instead of being dropped.
            if re.fullmatch(r"[A-Z][A-Z0-9_]+", value):
                nxt_name = assignment_name_at(i + 1)
                after = constants[i + 2] if i + 2 < len(constants) \
                    else None
                after_is_store_name = isinstance(after, str) and \
                    re.fullmatch(r"[A-Z][A-Z0-9_]+", after or "")
                if nxt_name is None or (
                        not re.fullmatch(r"[A-Z][A-Z0-9_]*", nxt_name)
                        and after_is_store_name) or (
                        isinstance(nxt, str) and nxt in defined_names):
                    # Deduplicated empty literal: the value lives in
                    # the shared ("") constants section, not in this
                    # module's sequence.  Resolve only with evidence:
                    # the empty literal exists in the shared section,
                    # is absent from this module's constants, and the
                    # store name itself declares an empty literal
                    # (BYTES_*EMPTY* -> b"", *EMPTY* -> "").  Anything else
                    # stays a named missing value, never a guess.
                    resolved = None
                    shared = list(shared_constants or ())
                    if "BYTES" in value and "EMPTY" in value and \
                            b"" in shared and b"" not in constants:
                        resolved = b""
                    elif "EMPTY" in value and "BYTES" not in value \
                            and "" in shared and "" not in constants:
                        resolved = ""
                    if resolved is not None:
                        events.append({"pos": i, "kind": "assignment",
                                       "name": value,
                                       "value": resolved})
                        unknowns.append(
                            f"module assignment {value}: empty literal "
                            f"recovered from shared constants section "
                            f"(deduplicated)")
                    else:
                        events.append({"pos": i, "kind": "assignment",
                                       "name": value, "value": None,
                                       "missing_value": True})
                        unknowns.append(
                            f"module assignment {value}: value not in "
                            f"module-body constant sequence "
                            f"(deduplicated or computed); bound to None")
                    consumed.add(i)
                    i += 1
                    continue
            # Literal store: value followed by its name.  A bare
            # stdlib-name string followed by an UPPER_SNAKE name is a
            # store of that string, not an import.
            name = assignment_name_at(i + 1)
            if name is not None and _literal(value) is not None \
                    and value not in dir(builtins) \
                    and (not _is_import_name(value, sibling_modules,
                                             module_name)
                         or re.fullmatch(r"[A-Z][A-Z0-9_]*", name)):
                events.append({"pos": i, "kind": "assignment",
                               "name": name, "value": value})
                consumed.update({i, i + 1})
                i += 2
                continue
            if _is_import_name(value, sibling_modules, module_name):
                events.append({"pos": i, "kind": "import", "name": value})
                consumed.add(i)
                i += 1
                continue
            i += 1
            continue
        # Non-string literal: store pairing, or a defaults/decorator
        # tuple sitting before a def marker (named unknown).
        name = assignment_name_at(i + 1)
        if name is not None and _literal(value) is not None \
                and not _is_unknown_constant(value):
            events.append({"pos": i, "kind": "assignment",
                           "name": name, "value": value})
            consumed.update({i, i + 1})
            i += 2
            continue
        nxt = constants[i + 1] if i + 1 < len(constants) else None
        if isinstance(value, tuple) and value and isinstance(nxt, str):
            # A defaults tuple sits immediately before the def marker
            # it belongs to, or before the qualname sequence of the
            # class creation whose __init__ it defaults.
            target = None
            if nxt in defined_names:
                target = defaults_target(nxt)
                cap = capacity(nxt)
            elif "." in nxt and nxt.split(".")[0] in class_names:
                target = nxt if nxt.endswith(".__init__") else None
                cap = capacity(nxt.split(".")[0])
            if target is not None and len(value) <= cap \
                    and all(_literal(v) is not None for v in value) \
                    and target not in defaults:
                defaults[target] = list(value)
                consumed.add(i)
                i += 1
                continue
            if nxt in defined_names or isinstance(
                    constants[i + 1] if i + 1 < len(constants) else None,
                    tuple):
                unknowns.append(
                    "tuple constant in module-body sequence not "
                    "recovered (possible defaults or decorator "
                    f"arguments) before {nxt!r}")
        i += 1
    events.sort(key=lambda e: e["pos"])
    return {"events": events, "consumed": consumed, "defaults": defaults,
            "class_docstrings": class_docstrings,
            "bases_evidence": bases_evidence}


def _reconstruct_one(module_name, constants, section_errors, sibling_modules,
                     hints_index, native_info, bodies_by_qualname=None,
                     shared_constants=()) -> tuple[str, dict]:
    bodies_by_qualname = bodies_by_qualname or {}
    unknowns: list[str] = []
    for err in section_errors or []:
        unknowns.append(f"constants parsing error: {err}")

    items: list[_Item] = []
    literals: list[object] = []
    literal_index_of: list[int] = []  # parallel: index into `constants`
    unknown_count = 0

    for idx, value in enumerate(constants):
        if _is_code_record(value):
            items.append(_Item(value, idx))
        elif _is_unknown_constant(value):
            unknown_count += 1
            unknowns.append(_describe_unknown(value))
        else:
            literals.append(value)
            literal_index_of.append(idx)

    # Heuristic docstrings: sentence-like string immediately following a
    # code record in the constants stream (mirrors co_consts layout), or
    # the first constant for the module docstring.  Always labelled.
    used_literal_positions: set[int] = set()
    pos_by_const_idx = {ci: p for p, ci in enumerate(literal_index_of)}
    module_docstring = None
    if constants and isinstance(constants[0], str) and _is_sentence_like(constants[0]):
        module_docstring = constants[0]
        if 0 in pos_by_const_idx:
            used_literal_positions.add(pos_by_const_idx[0])
    for item in items:
        if item.docstring:
            continue
        nxt = item.order + 1
        if nxt < len(constants) and isinstance(constants[nxt], str) \
                and _is_sentence_like(constants[nxt]):
            item.docstring = constants[nxt]
            item.docstring_heuristic = True
            if nxt in pos_by_const_idx:
                used_literal_positions.add(pos_by_const_idx[nxt])
    for item in items:
        if item.kind == "module" and item.docstring and not module_docstring:
            module_docstring = item.docstring
    module_record_idx = next(
        (i.order for i in items if i.kind == "module"), None)
    items = [i for i in items if i.kind != "module"]

    # Module docstring / filename just before the <module> record.
    if module_record_idx is not None:
        for back in (1, 2, 3):
            cand = module_record_idx - back
            if cand < 0 or not isinstance(constants[cand], str):
                continue
            text = constants[cand]
            if module_docstring is None and _is_sentence_like(text):
                module_docstring = text
                if cand in pos_by_const_idx:
                    used_literal_positions.add(pos_by_const_idx[cand])
            elif text.endswith(".py") and "/" not in text \
                    and " " not in text:
                if cand in pos_by_const_idx:
                    used_literal_positions.add(pos_by_const_idx[cand])

    # Classify items: classes with their methods, top-level functions,
    # and nested functions (qualname contains <locals> or the parent is
    # a known function).  Nested functions are hoisted to module level
    # with an explicit note; they are never grouped into a fake class.
    classes: dict[str, dict] = {}
    top_functions: list[_Item] = []
    nested_functions: list[_Item] = []
    top_function_names = {
        item.name for item in items
        if item.kind != "class" and "." not in item.qualname}
    for item in items:
        parts = item.qualname.split(".") if item.qualname else []
        if item.kind == "class":
            entry = classes.setdefault(item.name,
                                       {"record": item, "methods": []})
            entry["record"] = item
        elif len(parts) >= 2 and "<locals>" not in parts \
                and parts[-2] not in top_function_names:
            entry = classes.setdefault(parts[-2],
                                       {"record": None, "methods": []})
            entry["methods"].append(item)
        elif len(parts) >= 2:
            nested_functions.append(item)
        else:
            top_functions.append(item)

    def sort_key(item: _Item):
        return (item.line is None, item.line or 0, item.order)

    top_functions.sort(key=sort_key)
    nested_functions.sort(key=sort_key)
    for entry in classes.values():
        entry["methods"].sort(key=sort_key)

    init_capacities = {}
    for class_name, entry in classes.items():
        for method in entry["methods"]:
            if method.name == "__init__":
                count = _get(method.record, "arg_count")
                if isinstance(count, int) and count >= 1:
                    init_capacities[class_name] = count - 1

    # Module-body sequence (imports / assignments / def & class order /
    # defaults / base evidence), when a <module> record anchors it.
    region = None
    if module_record_idx is not None:
        region = _parse_module_region(
            constants, module_record_idx + 1, top_functions,
            set(classes), init_capacities, sibling_modules, module_name,
            unknowns, shared_constants=shared_constants)
        for ci in region["consumed"]:
            if ci in pos_by_const_idx:
                used_literal_positions.add(pos_by_const_idx[ci])
    events = region["events"] if region else []
    defaults_by_qualname = region["defaults"] if region else {}
    class_docstrings = region["class_docstrings"] if region else {}
    bases_evidence = region["bases_evidence"] if region else set()
    for class_name in class_docstrings:
        unknowns.append(f"class {class_name}: docstring paired by "
                        "module-body constant order (heuristic, "
                        "unverified)")

    # Assignments: explicit proven pairings plus module-body stores.
    assignments, consumed_const_idx = _proven_assignments(constants)
    for ci in consumed_const_idx:
        if ci in pos_by_const_idx:
            used_literal_positions.add(pos_by_const_idx[ci])
    region_assignments = [e for e in events if e["kind"] == "assignment"]
    if region_assignments:
        unknowns.append(
            "module assignments paired by module-body constant order "
            "(heuristic, unverified): "
            + ", ".join(e["name"] for e in region_assignments))
    if defaults_by_qualname:
        unknowns.append(
            "parameter defaults paired by module-body constant "
            "adjacency (heuristic, unverified): "
            + ", ".join(sorted(defaults_by_qualname)))

    # Names accounted for elsewhere are not duplicated into
    # _RECOVERED_CONSTANTS: qualname strings, name strings immediately
    # before their code record, and literal duplicates of assigned
    # string/bytes/container values.
    accounted_strings = {item.qualname for item in items if item.qualname}
    for item in items:
        prev = item.order - 1
        if prev >= 0 and constants[prev] == item.name:
            if prev in pos_by_const_idx:
                used_literal_positions.add(pos_by_const_idx[prev])
    assigned_rendered = set()
    for _name, value in assignments:
        if isinstance(value, (str, bytes, list, tuple, dict, set,
                              frozenset)):
            rendered = _literal(value)
            if rendered is not None:
                assigned_rendered.add(type(value).__name__ + ":" + rendered)
    for event in region_assignments:
        value = event["value"]
        if isinstance(value, (str, bytes, list, tuple, dict, set,
                              frozenset)):
            rendered = _literal(value)
            if rendered is not None:
                assigned_rendered.add(type(value).__name__ + ":" + rendered)

    recovered_literals: list[str] = []
    seen_literal_keys: set[str] = set()
    non_literal_count = 0
    for pos, value in enumerate(literals):
        if pos in used_literal_positions:
            continue
        if isinstance(value, str) and value in accounted_strings:
            continue
        rendered = _literal(value)
        if rendered is None:
            non_literal_count += 1
            unknowns.append(
                f"constant of type {type(value).__name__} could not be "
                "rendered as a literal; omitted")
            continue
        key = type(value).__name__ + ":" + rendered
        if key in seen_literal_keys or key in assigned_rendered:
            continue
        seen_literal_keys.add(key)
        recovered_literals.append(rendered)

    # Imports, by evidence tier.  Only region-proven or body-used
    # imports are emitted as code; low-confidence candidates are
    # comments so a wrong guess cannot break module loading.
    items_by_qualname = {item.qualname: item for item in items}
    body_loads = _body_global_loads(bodies_by_qualname, items_by_qualname)
    all_body_loads: set[str] = set()
    for names in body_loads.values():
        all_body_loads.update(names)
    defined_module_names = (
        {f.name for f in top_functions} | set(classes)
        | {e["name"] for e in region_assignments}
        | {name for name, _ in assignments})
    import_events = [e for e in events if e["kind"] == "import"]
    imported_names: set[str] = set()
    import_lines_by_pos: dict[int, str] = {}
    extra_import_lines: list[str] = []
    for event in import_events:
        name = event["name"]
        top = name.split(".")[0]
        if top in imported_names:
            continue
        imported_names.add(top)
        if top in all_body_loads:
            import_lines_by_pos[event["pos"]] = (
                f"import {name}  # recovered import (confidence: high) "
                "— name in module-body constant sequence and used in "
                "recovered bodies")
        else:
            import_lines_by_pos[event["pos"]] = (
                f"import {name}  # recovered import (confidence: "
                "medium) — name in module-body constant sequence; use "
                "in bodies not recovered")
            unknowns.append(f"import {name!r} inferred from module-body "
                            "constant sequence (medium confidence)")
    for name in sorted(all_body_loads):
        if name in imported_names or name in defined_module_names:
            continue
        if name in _STDLIB_MODULES and not keyword.iskeyword(name):
            imported_names.add(name)
            extra_import_lines.append(
                f"import {name}  # candidate import (confidence: "
                "medium) — used as a global in recovered bodies; "
                "import statement not recovered")
            unknowns.append(f"import {name!r} inferred from use in "
                            "recovered bodies (medium confidence)")
    string_constants = [v for v in literals if isinstance(v, str)]
    low_candidates: list[str] = []
    for text in string_constants:
        if not _is_import_name(text, sibling_modules, module_name):
            continue
        top = text.split(".")[0]
        if top in imported_names or text in low_candidates:
            continue
        if top in defined_module_names:
            continue
        low_candidates.append(text)
    for sibling in sorted(sibling_modules):
        if sibling in (module_name, "__main__") \
                or sibling in low_candidates \
                or sibling.split(".")[0] in imported_names:
            continue
        if _DOTTED_RE.match(sibling) \
                and not keyword.iskeyword(sibling.split(".")[0]):
            low_candidates.append(sibling)
    for text in low_candidates:
        extra_import_lines.append(
            f"# import {text}  # candidate import (confidence: low) — "
            "name matches a module; unverified and not emitted as code "
            "so a wrong guess cannot break loading")
        unknowns.append(f"candidate import {text!r} unverified")

    # Undefined globals used by recovered bodies (named, not invented).
    undefined = sorted(
        name for name in all_body_loads
        if name not in defined_module_names
        and name not in imported_names
        and name not in dir(builtins)
        and name not in ("__nuitka_unknown__", "__class__")
        and not name.startswith(("_tmp_", "_v_")))
    for name in undefined[:12]:
        unknowns.append(f"name {name!r} used in recovered bodies but not "
                        "defined at module level (import or global not "
                        "recovered)")
    if len(undefined) > 12:
        unknowns.append(f"and {len(undefined) - 12} more undefined "
                        "names in recovered bodies")

    total_functions = (len(top_functions) + len(nested_functions)
                       + sum(len(e["methods"]) for e in classes.values()))
    bodies_recovered = 0
    used_top_names: set[str] = set()

    # Class blocks.  A base class is emitted only with marker evidence
    # (__prepare__/__orig_bases__ in the module-body sequence) and a
    # single earlier-defined candidate class; otherwise the missing
    # base is a named unknown.
    class_order = sorted(
        classes.items(),
        key=lambda kv: sort_key(kv[1]["record"] or
                                (kv[1]["methods"][0]
                                 if kv[1]["methods"] else top_functions[0]))
        if (kv[1]["record"] or kv[1]["methods"]) else (True, 0, 0))
    # Defaults proven by function-creation calls in recovered
    # bodies, and decorators proven by decoration assignments.
    creation_defaults: dict[str, tuple] = {}
    for entry in bodies_by_qualname.values():
        if not isinstance(entry, dict):
            continue
        for event in entry.get("creation_events") or []:
            if isinstance(event, dict) and event.get("qualname"):
                creation_defaults[event["qualname"]] = (
                    event.get("defaults"), event.get("kwdefaults"))
    known_names = (defined_module_names | imported_names
                   | set(dir(builtins)))
    decorators_by_qualname = _decorators_from_bodies(
        bodies_by_qualname, items, known_names, unknowns)

    # Nested functions belong inside their parent: the qualname
    # proves the nesting, and placing them there restores closure
    # capture of the parent's locals.  Their original position
    # inside the parent body is not recovered and is named.
    # Comprehension/genexpr/lambda records are not defs in the
    # original source and stay hoisted with their note.
    item_qualnames = {item.qualname for item in items}
    nested_by_parent: dict[str, list[_Item]] = {}
    hoisted_nested: list[_Item] = []
    for item in nested_functions:
        parent = item.qualname.rsplit(".<locals>.", 1)[0] \
            if ".<locals>." in item.qualname else None
        if parent in item_qualnames and not item.name.startswith("<"):
            nested_by_parent.setdefault(parent, []).append(item)
        else:
            hoisted_nested.append(item)
    for children in nested_by_parent.values():
        children.sort(key=sort_key)
    bodies_recovered_box = [0]

    def make_block(item, indent, used_names, extra_notes=None,
                   depth=0):
        defaults_rendered, kwdefaults_rendered = \
            creation_defaults.get(item.qualname, (None, None))
        flines, recovered = _function_lines(
            item, indent, hints_index, unknowns, used_names,
            body_entry=bodies_by_qualname.get(item.qualname),
            defaults=defaults_by_qualname.get(item.qualname),
            extra_notes=extra_notes,
            defaults_rendered=defaults_rendered,
            kwdefaults_rendered=kwdefaults_rendered,
            decorators=decorators_by_qualname.get(item.qualname))
        bodies_recovered_box[0] += int(recovered)
        children = nested_by_parent.get(item.qualname, []) \
            if depth < 8 else []
        if children:
            child_used: set[str] = set()
            child_blocks: list[str] = []
            for child in children:
                free_vars = _get(child.record, "free_vars",
                                 default=()) or ()
                notes = [f"nested function placed inside "
                         f"{item.qualname}; original position in "
                         f"parent body not recovered"]
                if free_vars:
                    notes.append("free variables: "
                                 + ", ".join(str(v)
                                             for v in free_vars))
                unknowns.append(
                    f"{child.qualname}: nested position inside "
                    f"{item.qualname} not recovered (placed at "
                    f"start of parent body)")
                block = make_block(child, indent + "    ",
                                   child_used, notes, depth + 1)
                # A free variable assigned in the child body needs
                # a nonlocal declaration to mutate the closure
                # cell instead of shadowing it.
                body_entry = bodies_by_qualname.get(child.qualname)
                body_lines = body_entry.get("lines") or [] \
                    if isinstance(body_entry, dict) else []
                params = set()
                raw_args = _get(child.record, "arg_names",
                                default=()) or ()
                arg_count = _get(child.record, "arg_count") or 0
                if isinstance(arg_count, int):
                    params = {str(a) for a in raw_args[:arg_count]}
                def needs_nonlocal(var):
                    # Assigned in the child and read before that
                    # assignment (or augmented): the assignment
                    # mutates the closure cell.  A plain overwrite
                    # with no prior read is a local shadow in the
                    # recovered body, not proven nonlocal.
                    read = False
                    for ln in body_lines:
                        stripped = ln.strip()
                        if re.match(rf"{re.escape(var)}\s*"
                                    rf"(?:[+\-*/%@&|^]|//|\*\*)=",
                                    stripped):
                            return True
                        if re.match(rf"{re.escape(var)}\s*=(?!=)",
                                    stripped):
                            return read or bool(re.search(
                                rf"\b{re.escape(var)}\b",
                                stripped.split("=", 1)[1]))
                        if re.search(rf"\b{re.escape(var)}\b",
                                     stripped):
                            read = True
                    return False

                nonlocal_vars = [
                    str(v) for v in free_vars
                    if str(v) not in params and needs_nonlocal(str(v))]
                if nonlocal_vars:
                    def_idx = next(
                        (i for i, ln in enumerate(block)
                         if re.match(r"\s*(async\s+)?def\s", ln)),
                        None)
                    if def_idx is not None:
                        block.insert(
                            def_idx + 1,
                            indent + "        nonlocal "
                            + ", ".join(nonlocal_vars))
                child_blocks.extend(block)
                child_blocks.append("")
            # Closure cells whose initial assignment was not
            # recovered still need a binding in the parent, or the
            # child's nonlocal is a syntax error.  Bind them to
            # None with the gap named, never silently.
            parent_locals = [str(a) for a in
                             (_get(item.record, "arg_names",
                                   default=()) or ())]
            parent_arg_count = _get(item.record, "arg_count") or 0
            parent_params = set(parent_locals[:parent_arg_count]) \
                if isinstance(parent_arg_count, int) else set()
            parent_free = {str(v) for v in
                           (_get(item.record, "free_vars",
                                 default=()) or ())}
            bindings: list[str] = []
            for child in children:
                for var in (_get(child.record, "free_vars",
                                 default=()) or ()):
                    var = str(var)
                    if var in parent_params or var in parent_free \
                            or var not in parent_locals:
                        continue
                    if any(re.match(rf"\s*{re.escape(var)}\s*"
                                    rf"(?:[+\-*/%@&|^]|//|\*\*)?="
                                    rf"(?!=)", ln)
                           for ln in flines):
                        continue
                    line = (f"{indent}    {var} = None  # closure "
                            f"cell initial value not recovered")
                    if line not in bindings:
                        bindings.append(line)
                        unknowns.append(
                            f"{item.qualname}: closure variable "
                            f"{var!r} initial value not recovered "
                            f"(bound to None)")
            def_idx = next(
                (i for i, ln in enumerate(flines)
                 if re.match(r"\s*(async\s+)?def\s", ln)), None)
            if def_idx is not None:
                flines = flines[:def_idx + 1] + bindings \
                    + child_blocks + flines[def_idx + 1:]
        return flines

    earlier_classes: list[str] = []
    class_blocks: dict[str, list[str]] = {}
    for class_name, entry in class_order:
        record_item: _Item | None = entry["record"]
        methods: list[_Item] = entry["methods"]
        ident, changed = _sanitize_identifier(class_name,
                                              "RecoveredClass")
        base_ident, n = ident, 2
        while ident in used_top_names:
            ident = f"{base_ident}_{n}"
            n += 1
        used_top_names.add(ident)
        clines: list[str] = []
        if record_item is None:
            clines.append("# class inferred from method qualnames; "
                          "class record itself not recovered")
            unknowns.append(f"class {class_name}: inferred from method "
                            "qualnames only")
        if changed:
            clines.append(f"# original class name: {class_name!r} "
                          "(sanitised)")
        if record_item is not None and record_item.line:
            clines.append(f"# original line: {record_item.line}")
        base_clause = ""
        if class_name in bases_evidence:
            if len(earlier_classes) == 1:
                base_clause = f"({earlier_classes[0]})"
                clines.append(
                    f"# base class {earlier_classes[0]} inferred: "
                    "__prepare__/__orig_bases__ marker in module-body "
                    "sequence and it is the only earlier class "
                    "(heuristic, unverified)")
                unknowns.append(
                    f"class {class_name}: base class "
                    f"{earlier_classes[0]!r} inferred from marker "
                    "evidence (heuristic, unverified)")
            else:
                clines.append("# base class(es) not recovered "
                              "(__prepare__/__orig_bases__ marker "
                              "present; candidates: "
                              + (", ".join(earlier_classes) or "none")
                              + ")")
                unknowns.append(
                    f"class {class_name}: base class(es) not recovered "
                    f"(marker evidence; candidates: "
                    f"{earlier_classes or 'none'})")
        clines.append(f"class {ident}{base_clause}:")
        inner: list[str] = []
        if record_item is not None and record_item.docstring:
            if record_item.docstring_heuristic:
                inner.append("    # docstring below is a heuristic "
                             "candidate (unverified)")
            inner.append(f"    {record_item.docstring!r}")
        elif class_name in class_docstrings:
            inner.append("    # docstring below is a heuristic "
                         "candidate (unverified)")
            inner.append(f"    {class_docstrings[class_name]!r}")
        used_method_names: set[str] = set()
        for method in methods:
            inner.extend(make_block(method, "    ",
                                    used_method_names))
            inner.append("")
        if not methods:
            hints, _amb = _lookup_hints(hints_index, class_name,
                                        class_name)
            hint_body = _hints_as_body(hints) if hints else None
            if hint_body:
                inner.append("    # class body reconstructed from "
                             "lifted hints (unverified)")
                inner.extend("    " + ln if ln.strip() else ""
                             for ln in hint_body)
            else:
                inner.append("    # class body not recovered")
                inner.append("    pass")
                unknowns.append(f"class {class_name}: body not recovered")
        clines.extend(inner)
        class_blocks[class_name] = clines
        earlier_classes.append(ident)

    function_blocks: dict[str, list[str]] = {}
    for item in top_functions:
        function_blocks[item.qualname] = make_block(
            item, "", used_top_names)

    nested_blocks: list[tuple[_Item, list[str]]] = []
    for item in hoisted_nested:
        free_vars = _get(item.record, "free_vars", default=()) or ()
        notes = ["nested function hoisted to module level; closure "
                 "not recovered"]
        if free_vars:
            notes.append("free variables: "
                         + ", ".join(str(v) for v in free_vars))
        unknowns.append(f"{item.qualname}: nested function hoisted to "
                        "module level; closure not recovered")
        flines = make_block(item, "", used_top_names, notes)
        nested_blocks.append((item, flines))
    bodies_recovered = bodies_recovered_box[0]

    # Statement order: module-body event positions when available,
    # otherwise imports, assignments, then defs/classes by line.
    event_pos = {}
    for event in events:
        if event["kind"] in ("def", "class"):
            event_pos.setdefault(event["name"], event["pos"])
    marked_lines = []
    for item in top_functions:
        if item.name in event_pos and item.line:
            marked_lines.append((item.line, event_pos[item.name]))
    for class_name, entry in classes.items():
        anchor = entry["record"] or (entry["methods"][0]
                                     if entry["methods"] else None)
        if class_name in event_pos and anchor is not None and anchor.line:
            marked_lines.append((anchor.line, event_pos[class_name]))

    def block_key(name, line):
        if name in event_pos:
            return float(event_pos[name])
        if marked_lines and line:
            before = [pos for ln, pos in marked_lines if ln < line]
            if before:
                return max(before) + 0.5
            return min(pos for _ln, pos in marked_lines) - 0.5
        return 100000.0 + (line or 0)

    statements: list[tuple[float, list[str]]] = []
    if events:
        emitted_defs: set[str] = set()
        for event in events:
            if event["kind"] == "import":
                line = import_lines_by_pos.get(event["pos"])
                if line:
                    statements.append((float(event["pos"]), [line]))
            elif event["kind"] == "assignment":
                if event.get("missing_value"):
                    line = (f"{event['name']} = None  # value not "
                            f"recovered (deduplicated or computed "
                            f"constant)")
                else:
                    line = f"{event['name']} = " \
                           f"{_literal(event['value'])}"
                statements.append((float(event["pos"]), [line]))
            elif event["kind"] == "def" \
                    and event["name"] not in emitted_defs:
                emitted_defs.add(event["name"])
                for item in top_functions:
                    if item.name == event["name"]:
                        statements.append((float(event["pos"]),
                                           function_blocks[item.qualname]))
            elif event["kind"] == "class" \
                    and event["name"] not in emitted_defs:
                emitted_defs.add(event["name"])
                statements.append((float(event["pos"]),
                                   class_blocks[event["name"]]))
        for item in top_functions:
            if item.name not in emitted_defs:
                statements.append((block_key(item.name, item.line),
                                   function_blocks[item.qualname]))
        for class_name, entry in classes.items():
            if class_name not in emitted_defs:
                anchor = entry["record"] or (
                    entry["methods"][0] if entry["methods"] else None)
                statements.append((
                    block_key(class_name,
                              anchor.line if anchor else None),
                    class_blocks[class_name]))
        # Proven pairings have no event position; keep them first.
        proven_lines = [f"{name} = {_literal(value)}"
                        for name, value in assignments]
        if proven_lines:
            statements.append((-1.0, proven_lines))
    else:
        legacy: list[str] = []
        legacy.extend(extra_import_lines)
        extra_import_lines = []
        if assignments:
            if legacy:
                legacy.append("")
            legacy.append("# Constants with an explicitly recovered "
                          "name/value pairing:")
            legacy.extend(f"{name} = {_literal(value)}"
                          for name, value in assignments)
        if legacy:
            statements.append((0.0, legacy))
        for item in top_functions:
            statements.append((1000.0 + (item.line or 0),
                               function_blocks[item.qualname]))
        for class_name, entry in classes.items():
            anchor = entry["record"] or (
                entry["methods"][0] if entry["methods"] else None)
            statements.append((1000.0 + (anchor.line if anchor else 0),
                               class_blocks[class_name]))

    # Hoisted nested functions go right after their parent block.
    parent_keys: dict[str, float] = {}
    for item in top_functions:
        parent_keys[item.qualname] = block_key(item.name, item.line) \
            if events else 1000.0 + (item.line or 0)
    for class_name, entry in classes.items():
        anchor = entry["record"] or (
            entry["methods"][0] if entry["methods"] else None)
        parent_keys[class_name] = block_key(
            class_name, anchor.line if anchor else None) if events \
            else 1000.0 + (anchor.line if anchor else 0)
        for method in entry["methods"]:
            parent_keys[method.qualname] = parent_keys[class_name]
    for item, flines in nested_blocks:
        parent = item.qualname.split(".<locals>.")[0]
        key = parent_keys.get(parent, 200000.0) + 0.1 \
            + (item.line or 0) / 1000000.0
        statements.append((key, flines))
    statements.sort(key=lambda s: s[0])

    body_lines: list[str] = []
    if module_docstring:
        body_lines.append("# module docstring below is a heuristic "
                          "candidate (unverified)")
        body_lines.append(repr(module_docstring))
        body_lines.append("")
    if extra_import_lines:
        body_lines.extend(extra_import_lines)
        body_lines.append("")
    if any("__nuitka_unknown__" in ln
           for entry in bodies_by_qualname.values()
           if isinstance(entry, dict)
           for ln in (entry.get("lines") or [])):
        if "__nuitka_unknown__" in defined_module_names:
            unknowns.append("module defines __nuitka_unknown__ itself; "
                            "recovered-body placeholder may be shadowed")
        body_lines.append("# Reconstruction metadata (not original "
                          "module statements):")
        body_lines.append("def __nuitka_unknown__(what):")
        body_lines.append("    # Placeholder for a native construct "
                          "that was")
        body_lines.append("    # not recovered; raising is deliberate "
                          "and loud.")
        body_lines.append("    raise NotImplementedError(")
        body_lines.append('        "unrecovered native construct: " '
                          "+ str(what))")
        body_lines.append("")
    if recovered_literals:
        const_name = "_RECOVERED_CONSTANTS"
        suffix = 2
        while const_name in defined_module_names:
            const_name = f"_RECOVERED_CONSTANTS_{suffix}"
            suffix += 1
        body_lines.append("# Recovered module constants.  Their "
                          "original variable")
        body_lines.append("# names were not proven, so they are "
                          "grouped here rather")
        body_lines.append("# than assigned invented names.  "
                          "Reconstruction metadata,")
        body_lines.append("# not an original module statement.")
        body_lines.append(f"{const_name} = (")
        for rendered in recovered_literals:
            body_lines.append(f"    {rendered},")
        body_lines.append(")")
        body_lines.append("")
    if events:
        body_lines.append("# Module statements in module-body "
                          "constant sequence order (heuristic).")
        body_lines.append("")
    for _key, block in statements:
        body_lines.extend(block)
        body_lines.append("")

    main_items = [f for f in top_functions if f.name == "main"]
    if module_name == "__main__" and main_items:
        # No __name__/__main__ constants survive in the module section
        # (the comparison is folded for the entry module), so the
        # guard is labelled inference, placed after every recovered
        # module statement so importing never runs main().
        main_pos = event_pos.get("main")
        last_pos = max((e["pos"] for e in events), default=None)
        body_lines.append("# Entry guard inferred: this is the "
                          "__main__ module and it defines main();")
        if main_pos is not None and main_pos == last_pos:
            body_lines.append("# the main() definition is the last "
                              "module statement in the constant")
            body_lines.append("# sequence.  The original guard was "
                              "not directly recovered.")
        else:
            body_lines.append("# the original guard was not directly "
                              "recovered.")
        arg_count = _get(main_items[0].record, "arg_count")
        if isinstance(arg_count, int) and arg_count > 0 \
                and not defaults_by_qualname.get("main"):
            body_lines.append("# main() takes parameters; the "
                              "original call arguments were not "
                              "recovered.")
            unknowns.append("main() takes parameters; entry call "
                            "arguments not recovered")
        body_lines.append('if __name__ == "__main__":')
        body_lines.append("    main()")
        body_lines.append("")

    if native_info and isinstance(native_info, dict):
        nfuncs = native_info.get("functions") or []
        if nfuncs:
            body_lines.append(
                f"# Native analysis found {len(nfuncs)} native "
                "function(s); see report for details.")
            body_lines.append("")

    known_constants = len(recovered_literals) + len(assignments) \
        + len(region_assignments)
    total_constants = known_constants + unknown_count + non_literal_count
    body_ratio = (bodies_recovered / total_functions) \
        if total_functions else 0.5
    const_ratio = (known_constants / total_constants) \
        if total_constants else 0.5
    confidence = round(min(_MAX_CONFIDENCE,
                           0.55 * body_ratio + 0.35 * const_ratio + 0.05), 3)
    if total_functions and bodies_recovered == 0:
        confidence = min(confidence, 0.45)

    header = [
        "# Recovered source — reconstructed from compiled constants and",
        "# code records.  This is NOT the original source code.",
        f"# Module: {module_name}",
        f"# Confidence (heuristic, 0..1): {confidence}",
        "# Limits: bodies are recovered from attributed native code",
        "# where measured; partial bodies are labelled and unknown",
        "# constructs raise via __nuitka_unknown__ / NotImplementedError.",
        "# Module statement order, imports, assignments, defaults and",
        "# docstrings are read from the module-body constant sequence",
        "# where available and labelled with their confidence inline.",
        "",
    ]
    source = "\n".join(header + body_lines).rstrip() + "\n"

    # Final safety net: output must compile.  A recovered body can
    # contain an empty structured block (an ``if`` whose branch was
    # pruned); repair those with an explicit ``pass`` instead of
    # discarding the whole module, and name every repair.  Anything
    # else uncompilable falls back to a minimal module that says so.
    for _repair in range(64):
        try:
            compile(source, f"<recovered:{module_name}>", "exec")
            break
        except SyntaxError as exc:
            lines = source.splitlines()
            header_idx = (exc.lineno or 1) - 2
            if "expected an indented block" not in (exc.msg or ""):
                # Replace the single uncompilable recovered line with
                # a loud placeholder and retry, rather than discarding
                # the whole module for one bad lifted line.  Each
                # replacement is named in unknowns.
                bad_idx = (exc.lineno or 1) - 1
                if not 0 <= bad_idx < len(lines) \
                        or not lines[bad_idx].strip() \
                        or lines[bad_idx].lstrip().startswith("#"):
                    unknowns.append(
                        f"reconstructed source failed to compile ({exc}); "
                        "emitted minimal fallback")
                    source = (
                        "# Recovered source — reconstruction failed to "
                        "produce valid\n"
                        f"# Python for module {module_name!r}; see report "
                        "unknowns.\n"
                        "_RECOVERED_CONSTANTS = ()\n"
                    )
                    confidence = min(confidence, 0.1)
                    break
                bad = lines[bad_idx]
                indent = bad[:len(bad) - len(bad.lstrip())]
                lines[bad_idx] = (
                    indent + "raise NotImplementedError("
                    "'uncompilable recovered line; see report unknowns')"
                    f"  # was: {bad.strip()[:80]}")
                source = "\n".join(lines) + "\n"
                unknowns.append(
                    f"uncompilable recovered line {bad_idx + 1} replaced "
                    f"with NotImplementedError ({exc.msg})")
                continue
            if not 0 <= header_idx < len(lines):
                unknowns.append(
                    f"reconstructed source failed to compile ({exc}); "
                    "emitted minimal fallback")
                source = (
                    "# Recovered source — reconstruction failed to "
                    "produce valid\n"
                    f"# Python for module {module_name!r}; see report "
                    "unknowns.\n"
                    "_RECOVERED_CONSTANTS = ()\n"
                )
                confidence = min(confidence, 0.1)
                break
            header = lines[header_idx]
            indent = header[:len(header) - len(header.lstrip())]
            lines.insert(header_idx + 1,
                         indent + "    pass  # empty recovered block; "
                                  "branch body not recovered")
            source = "\n".join(lines) + "\n"
            unknowns.append(
                "empty recovered block repaired with pass at line "
                f"{header_idx + 1}; branch body not recovered")

    deduped = list(dict.fromkeys(unknowns))
    stats = {
        "functions": total_functions,
        "bodies_recovered": bodies_recovered,
        "bodies_partial": sum(
            1 for e in bodies_by_qualname.values()
            if isinstance(e, dict) and e.get("lines")
            and not e.get("recovered")),
        "classes": len(classes),
        "constants": known_constants,
        "imports": len(imported_names),
        "assignments": len(assignments) + len(region_assignments),
        "module_body_ordered": bool(events),
        "confidence": confidence,
        "unknowns": deduped,
    }
    return source, stats


def reconstruct_modules(sections, native_info=None, lifted=None,
                        bodies=None) -> dict:
    """Reconstruct Python modules from parsed constants sections.

    ``sections``: list of dicts ``{"name", "constants", "errors"}``.
    ``native_info``: optional dict from native analysis.
    ``lifted``: optional dict ``{"available", "functions": [...]}``.

    Returns ``{"modules": {name: source}, "stats": {name: {...}}}``.
    """
    hints_index = _hint_index(lifted)
    sections = sections or []

    # The "" section holds shared/global constants and ".bytecode" /
    # ".files" are containers, not Python modules; reconstructing them
    # as modules would invent files that never existed.
    skipped_sections: list[str] = []
    shared_constants: list = []
    for section in sections:
        if _get(section, "name", "module", "module_name",
                default=None) == "":
            shared_constants = list(
                _get(section, "constants", default=[]) or [])
    kept_sections = []
    for section in sections:
        raw_name = _get(section, "name", "module", "module_name", default=None)
        if raw_name in ("", ".bytecode", ".files"):
            skipped_sections.append(str(raw_name))
            continue
        kept_sections.append(section)
    sections = kept_sections

    names: list[str] = []
    for section in sections:
        name = _get(section, "name", "module", "module_name", default="__main__")
        names.append(str(name) if name else "__main__")
    sibling_modules = set(names)

    modules: dict[str, str] = {}
    stats: dict[str, dict] = {}
    for section, module_name in zip(sections, names):
        constants = _get(section, "constants", default=[]) or []
        if not isinstance(constants, (list, tuple)):
            constants = [constants]
        errors = _get(section, "errors", default=[]) or []
        bodies_for_module = {}
        if isinstance(bodies, dict):
            raw_bodies = bodies.get("bodies") if "bodies" in bodies else bodies
            if isinstance(raw_bodies, dict):
                for key, entry in raw_bodies.items():
                    if isinstance(key, tuple) and len(key) == 2:
                        if key[0] == module_name:
                            bodies_for_module[key[1]] = entry
                    elif isinstance(entry, dict) and module_name in (
                            "__main__",) and key not in bodies_for_module:
                        bodies_for_module[key] = entry
        source, mod_stats = _reconstruct_one(
            module_name, list(constants), list(errors),
            sibling_modules, hints_index, native_info,
            bodies_by_qualname=bodies_for_module,
            shared_constants=shared_constants)
        # Duplicate module names: keep both, suffix later ones.
        key, n = module_name, 2
        while key in modules:
            key = f"{module_name}_{n}"
            n += 1
        modules[key] = source
        stats[key] = mod_stats
    return {"modules": modules, "stats": stats,
            "skipped_sections": skipped_sections}
