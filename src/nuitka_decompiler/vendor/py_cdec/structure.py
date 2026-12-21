"""CFG-driven structuring for try/except/finally, except* and with.

The flat statement stream produced by ``main`` carries an offset for
every statement and marker.  This pass matches those items against the
control-flow graph built by ``cfg.build_cfg`` -- in particular the
exception regions (``co_exceptiontable`` from 3.11, ``SETUP_*``
handlers before that) -- and rebuilds the block structure the compiler
flattened:

* ``try`` / ``except`` (typed, tuple, bare, ``as`` name, several
  clauses) / ``else`` / ``finally``,
* ``except*`` exception-group clauses,
* ``with`` for a single context manager,
* a ``try`` whose handler is reached through the cleanup chain of an
  inner ``try`` (nested try/except).

Every pattern is recognised from instruction evidence, never guessed:
the handler at a region target is parsed instruction by instruction
(clause type, ``as`` name, body bounds, exit jump), the finally body
must match its duplicated copy in the normal continuation, and the
else/after split must be explained by the handler exit jump.  When
any of that does not line up, the construct is left flat exactly as
the linear pass emitted it, so recovery never gets worse than the
fallback.  Unrecognised shapes are therefore declared by omission in
the measured suites rather than papered over.

The pass is deliberately decoupled from ``main``: it receives a
context with the instruction list, the CFG regions, a callback that
renders an instruction slice as one expression, and the existing
if/for block builder for everything it does not structure itself.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

__all__ = ["render_block", "render_items"]

_CLEANUP_RE = re.compile(r"^([A-Za-z_]\w*) = None$")
_DEL_RE = re.compile(r"^del ([A-Za-z_]\w*)$")
_ENTER_RE = re.compile(
    r"^(?:([A-Za-z_]\w*) = )?(.+)\.__enter__\(\)$")
_EXIT_RE = re.compile(r"^(.+)\.__exit__(\(None, None, None\))?$")
_SYNTHETIC_STMT = (
    "None(None, None)",
)


def _indent(lines: List[str]) -> List[str]:
    return ["    " + line if line else line for line in lines]


class _Context:
    """Everything the structuring pass needs from ``main``."""

    def __init__(self, raw: Dict[str, Any]):
        self.code = raw["code"]
        self.version = raw.get("version")
        self.instrs = list(raw["instrs"])
        self.regions = list(raw.get("regions") or [])
        self.build_block = raw["build_block"]
        self.expr_from_slice = raw["expr_from_slice"]
        self._handler_cache: Dict[int, Optional[Dict[str, Any]]] = {}
        self.active_match = raw.setdefault("_active_match", set())
        self.active_try = raw.setdefault("_active_try", set())
        self._by_offset = {}
        for index, instr in enumerate(self.instrs):
            self._by_offset.setdefault(instr.offset, index)

    def index_at(self, offset: int) -> Optional[int]:
        index = self._by_offset.get(offset)
        if index is not None:
            return index
        for index, instr in enumerate(self.instrs):
            if instr.offset >= offset:
                return index
        return None

    def handler(self, target: int) -> Optional[Dict[str, Any]]:
        if target not in self._handler_cache:
            try:
                self._handler_cache[target] = _parse_handler(self, target)
            except Exception:
                self._handler_cache[target] = None
        return self._handler_cache[target]


# ---------------------------------------------------------------------------
# Handler parsing (instruction level)
# ---------------------------------------------------------------------------

def _skip(instrs, index, opnames):
    while index < len(instrs) and instrs[index].opname in opnames:
        index += 1
    return index


def _cleanup_end(instrs, index):
    """Index after a COPY/POP_EXCEPT/RERAISE cleanup block, if present."""
    probe = _skip(instrs, index, ("COPY", "POP_EXCEPT"))
    if probe < len(instrs) and instrs[probe].opname == "RERAISE":
        return probe + 1
    return index


def _parse_handler(ctx: _Context, target: int) -> Optional[Dict[str, Any]]:
    instrs = ctx.instrs
    index = ctx.index_at(target)
    if index is None or instrs[index].offset != target:
        return None
    index = _skip(instrs, index, ("PUSH_EXC_INFO", "DUP_TOP"))
    if index >= len(instrs):
        return None
    if instrs[index].opname == "WITH_EXCEPT_START":
        return {"type": "with", "target": target, "clauses": [],
                "end_offset": _with_handler_end(ctx, index)}
    clauses = []
    clause_at = index
    while clause_at is not None and clause_at < len(instrs):
        clause, clause_at = _parse_clause(ctx, clause_at, first=not clauses)
        if clause is None:
            if clauses:
                return None
            return _parse_finally_handler(ctx, target, index)
        clauses.append(clause)
        if clause.get("bare") or clause.get("star_prep"):
            break
    if not clauses:
        return None
    end_offset = clauses[-1]["end_offset"]
    nxt = clauses[-1].get("next_offset")
    if nxt is not None:
        nxt_index = ctx.index_at(nxt)
        if nxt_index is not None and nxt_index < len(instrs):
            opname = instrs[nxt_index].opname
            if opname == "RERAISE":
                end = _cleanup_end(instrs, nxt_index + 1)
                end_offset = (instrs[end].offset if end < len(instrs)
                              else _code_end(ctx))
            elif opname == "POP_TOP":
                # except* preparation block after the last clause.
                end_offset = _star_prep_end(ctx, nxt_index, end_offset)
    return {"type": "except", "target": target, "clauses": clauses,
            "end_offset": end_offset}


def _code_end(ctx: _Context) -> int:
    return (ctx.instrs[-1].offset + 16) if ctx.instrs else 0


def _with_handler_end(ctx: _Context, index: int) -> int:
    instrs = ctx.instrs
    # WITH_EXCEPT_START; POP_JUMP_IF_TRUE cleanup; RERAISE; cleanup:
    # POP_TOP/POP_EXCEPT pops, then either a jump back to the
    # continuation (3.12+) or fallthrough into the code after the
    # with statement (3.11).  The handler ends where the cleanup
    # block ends, never inside the following code.
    probe = index + 1
    if probe < len(instrs) and instrs[probe].opname.startswith("POP_JUMP"):
        cleanup = ctx.index_at(instrs[probe].argval)
        if cleanup is not None:
            probe = cleanup
            while probe < len(instrs) and instrs[probe].opname in (
                    "POP_TOP", "POP_EXCEPT", "NOT_TAKEN", "NOP"):
                probe += 1
            if probe < len(instrs) and instrs[probe].opname.startswith(
                    ("JUMP_BACKWARD", "JUMP_ABSOLUTE", "JUMP")):
                return instrs[probe].offset + 16
            if probe < len(instrs):
                return instrs[probe].offset
    end = instrs[index].offset
    for probe in range(index, min(len(instrs), index + 16)):
        instr = instrs[probe]
        end = instr.offset + 16
        if instr.opname.startswith("JUMP_BACKWARD"):
            break
    return end


def _star_prep_end(ctx: _Context, index: int, fallback: int) -> int:
    instrs = ctx.instrs
    for probe in range(index, min(len(instrs), index + 20)):
        instr = instrs[probe]
        if instr.opname.startswith(("JUMP_FORWARD", "JUMP")) and \
                isinstance(instr.argval, int) and instr.argval > instr.offset:
            # Jump to the code after the whole except* statement.
            return instr.argval
        if instr.opname == "RERAISE":
            end = _cleanup_end(instrs, probe + 1)
            return instrs[end].offset if end < len(instrs) else _code_end(ctx)
    return fallback


def _parse_finally_handler(ctx: _Context, target: int,
                           index: int) -> Optional[Dict[str, Any]]:
    """A handler with no CHECK_EXC_MATCH is a finally body + RERAISE."""
    instrs = ctx.instrs
    depth = 0
    for probe in range(index, len(instrs)):
        opname = instrs[probe].opname
        if opname == "PUSH_EXC_INFO":
            depth += 1
        elif opname == "POP_EXCEPT":
            depth -= 1
        elif opname == "RERAISE" and depth <= 0:
            end = _cleanup_end(instrs, probe + 1)
            return {"type": "finally", "target": target, "clauses": [],
                    "body_start": instrs[index].offset,
                    "body_end": instrs[probe].offset,
                    "end_offset": (instrs[end].offset
                                   if end < len(instrs) else _code_end(ctx))}
        elif opname in ("CHECK_EXC_MATCH", "CHECK_EG_MATCH",
                        "WITH_EXCEPT_START") and depth <= 0:
            return None
    return None


def _parse_clause(ctx: _Context, index: int, first: bool):
    """One except clause; returns (clause, next_clause_index|None)."""
    instrs = ctx.instrs
    # except* prologue: BUILD_LIST 0; COPY 2 (3.12+) or
    # COPY 1; BUILD_LIST 0; SWAP 2 (3.11), first clause only.
    if first and instrs[index].opname in ("BUILD_LIST", "COPY"):
        probe = index
        while probe < len(instrs) and instrs[probe].opname in (
                "BUILD_LIST", "COPY", "SWAP"):
            probe += 1
        if probe < len(instrs) and any(
                instrs[scan].opname == "CHECK_EG_MATCH"
                for scan in range(probe, min(len(instrs), probe + 4))):
            index = probe
    # Bare except: POP_TOP; POP_EXCEPT; body.
    if instrs[index].opname == "POP_TOP":
        probe = _skip(instrs, index + 1, ("POP_EXCEPT", "POP_TOP"))
        if probe == index + 1:
            return None, None
        body = _clause_body(ctx, probe, None, star=False)
        if body is None:
            return None, None
        body.update({"type_expr": None, "as_name": None, "star": False,
                     "bare": True, "next_offset": None})
        return body, None
    check = None
    for probe in range(index, min(len(instrs), index + 16)):
        if instrs[probe].opname in ("CHECK_EXC_MATCH", "CHECK_EG_MATCH",
                                    "JUMP_IF_NOT_EXC_MATCH"):
            check = probe
            break
        if instrs[probe].opname in ("RERAISE", "RETURN_VALUE",
                                    "RETURN_CONST", "POP_EXCEPT"):
            break
    if check is None:
        return None, None
    star = instrs[check].opname == "CHECK_EG_MATCH"
    type_expr = ctx.expr_from_slice(index, check)
    if not type_expr or "<?" in type_expr or "_exc_info" in type_expr:
        return None, None
    probe = check + 1
    next_offset = None
    if instrs[check].opname == "JUMP_IF_NOT_EXC_MATCH":
        next_offset = instrs[check].argval
    else:
        probe = _skip(instrs, probe, ("COPY",))
        if probe >= len(instrs) or not instrs[probe].opname.startswith(
                "POP_JUMP"):
            return None, None
        next_offset = instrs[probe].argval
        probe += 1
    probe = _skip(instrs, probe, ("NOT_TAKEN", "NOP"))
    as_name = None
    # POP_TOP (no name) or STORE_* name, with legacy POP_TOP padding.
    seen_pop = False
    while probe < len(instrs):
        opname = instrs[probe].opname
        if opname == "POP_TOP" and not seen_pop:
            seen_pop = True
            probe += 1
            continue
        if opname == "POP_TOP" and as_name is not None:
            probe += 1
            continue
        if opname.startswith("STORE_") and isinstance(
                instrs[probe].argval, str) and as_name is None:
            as_name = instrs[probe].argval
            probe += 1
            continue
        if opname in ("SETUP_FINALLY", "SETUP_CLEANUP"):
            probe += 1
            continue
        break
    if probe >= len(instrs):
        return None, None
    body = _clause_body(ctx, probe, as_name, star=star)
    if body is None:
        return None, None
    body.update({"type_expr": type_expr, "as_name": as_name,
                 "star": star, "bare": False, "next_offset": next_offset})
    next_index = None
    if next_offset is not None and not star:
        candidate = ctx.index_at(next_offset)
        if candidate is not None and candidate < len(instrs) and \
                instrs[candidate].opname not in ("RERAISE",):
            # Another clause follows unless this is the reraise block.
            following = _skip(instrs, candidate, ("BUILD_LIST", "COPY"))
            if following < len(instrs) and instrs[following].opname not in (
                    "RERAISE", "POP_TOP"):
                next_index = candidate
            elif following < len(instrs) and \
                    instrs[following].opname == "POP_TOP":
                # Bare except as the last clause.
                next_index = candidate
    if star and next_offset is not None:
        candidate = ctx.index_at(next_offset)
        if candidate is not None and candidate < len(instrs):
            probe2 = _skip(instrs, candidate, ("POP_TOP",))
            # A further except* clause starts with a type load; the
            # preparation block starts with LIST_APPEND.
            if probe2 < len(instrs) and instrs[probe2].opname not in (
                    "LIST_APPEND", "CALL_INTRINSIC_2", "PREP_RERAISE_STAR"):
                next_index = probe2
            else:
                body["star_prep"] = True
    return body, next_index


def _clause_body(ctx: _Context, index: int, as_name: Optional[str],
                 star: bool) -> Optional[Dict[str, Any]]:
    """Body bounds and exit for one clause, from its first instruction."""
    instrs = ctx.instrs
    body_start = instrs[index].offset
    depth = 0
    probe = index
    while probe < len(instrs):
        instr = instrs[probe]
        opname = instr.opname
        if opname == "PUSH_EXC_INFO":
            depth += 1
        elif opname == "POP_EXCEPT":
            if depth == 0:
                return _clause_exit(ctx, probe, body_start, as_name)
            depth -= 1
        elif depth == 0 and as_name and opname == "LOAD_CONST" and \
                instr.argval is None and probe + 2 < len(instrs) and \
                instrs[probe + 1].opname.startswith("STORE_") and \
                instrs[probe + 1].argval == as_name and \
                instrs[probe + 2].opname.startswith("DELETE_"):
            # except-as / except* cleanup: name = None; del name.
            return _clause_exit(ctx, probe, body_start, as_name,
                                cleanup_at=probe)
        elif depth == 0 and opname in ("RETURN_VALUE", "RETURN_CONST"):
            return {"body_start": body_start,
                    "body_end": instr.offset + 16,
                    "end_offset": instr.offset + 16,
                    "exit_target": None, "terminates": True}
        probe += 1
    return None


def _clause_exit(ctx: _Context, index: int, body_start: int,
                 as_name: Optional[str],
                 cleanup_at: Optional[int] = None) -> Dict[str, Any]:
    instrs = ctx.instrs
    body_end = instrs[index].offset
    probe = index
    # Skip POP_EXCEPT and the as-name cleanup in either order.
    while probe < len(instrs):
        opname = instrs[probe].opname
        if opname in ("POP_EXCEPT", "LIST_APPEND", "POP_TOP"):
            probe += 1
            continue
        if opname == "LOAD_CONST" and instrs[probe].argval is None and \
                probe + 2 < len(instrs) and \
                instrs[probe + 1].opname.startswith("STORE_") and \
                instrs[probe + 2].opname.startswith("DELETE_"):
            probe += 3
            continue
        break
    exit_target = None
    terminates = False
    end_offset = instrs[probe].offset if probe < len(instrs) else _code_end(ctx)
    if probe < len(instrs):
        instr = instrs[probe]
        if instr.opname.startswith(("JUMP_FORWARD", "JUMP_BACKWARD",
                                    "JUMP")) and isinstance(
                instr.argval, int):
            exit_target = instr.argval
            end_offset = instr.offset + 16
        elif instr.opname in ("RETURN_VALUE", "RETURN_CONST",
                              "RAISE_VARARGS", "RERAISE"):
            terminates = True
            end_offset = instr.offset + 16
        else:
            # Fall through to the code after the handler.
            exit_target = instr.offset
            end_offset = instr.offset
    return {"body_start": body_start, "body_end": body_end,
            "end_offset": end_offset, "exit_target": exit_target,
            "terminates": terminates}


# ---------------------------------------------------------------------------
# Item helpers
# ---------------------------------------------------------------------------

def _items_between(items, start, end, lo, hi):
    return [item for item in items[start:end] if lo <= item[1] < hi]


def _first_at_or_after(items, start, end, offset):
    for index in range(start, end):
        if items[index][1] >= offset:
            return index
    return end


def _is_synthetic(item, as_names) -> bool:
    kind, _offset, text = item[0], item[1], item[2]
    if kind == "if" and "_exc_info" in str(text):
        return True
    if kind == "jump":
        return True
    if kind != "stmt":
        return False
    if text in _SYNTHETIC_STMT:
        return True
    match = _CLEANUP_RE.match(text) or _DEL_RE.match(text)
    if match and match.group(1) in as_names:
        return True
    if "_exc_info" in text:
        return True
    if _EXIT_RE.match(text) and not text.endswith(")"):
        return True
    return False


def _strip_cleanup(items, as_names):
    return [item for item in items if not _is_synthetic(item, as_names)]


def _stmt_texts(items):
    return [item[2] for item in items if item[0] == "stmt"]


def _top_level(items, start, end, index) -> bool:
    """True when no if/for marker before ``index`` spans over it."""
    for probe in range(start, index):
        item = items[probe]
        if item[0] in ("if", "for"):
            try:
                target = int(item[3])
            except (TypeError, ValueError):
                continue
            if target > items[index][1]:
                return False
    return True


# ---------------------------------------------------------------------------
# Construct recognition
# ---------------------------------------------------------------------------

class _Construct:
    def __init__(self, start_idx, end_idx, lines, after_items):
        self.start_idx = start_idx
        self.end_idx = end_idx
        self.lines = lines
        self.after_items = after_items


def _legacy_regions(ctx: _Context):
    """Synthetic regions for SETUP_FINALLY / SETUP_WITH (3.9/3.10)."""
    regions = []
    instrs = ctx.instrs
    for index, instr in enumerate(instrs):
        if instr.opname not in ("SETUP_FINALLY", "SETUP_WITH",
                                "SETUP_EXCEPT", "SETUP_CLEANUP"):
            continue
        target = instr.argval
        if not isinstance(target, int):
            continue
        depth = 1
        body_end = None
        for probe in range(index + 1, len(instrs)):
            opname = instrs[probe].opname
            if opname in ("SETUP_FINALLY", "SETUP_WITH", "SETUP_EXCEPT",
                          "SETUP_CLEANUP"):
                depth += 1
            elif opname == "POP_BLOCK":
                depth -= 1
                if depth == 0:
                    body_end = instrs[probe].offset
                    break
        if body_end is None:
            continue
        regions.append({"start": instr.offset + 2, "end": body_end,
                        "target": target, "depth": 0, "lasti": False,
                        "legacy": instr.opname})
    return regions


def _all_regions(ctx: _Context):
    regions = list(ctx.regions)
    if ctx.version and ctx.version < (3, 11):
        regions = regions + _legacy_regions(ctx)
    # The CFG core may already synthesise legacy regions; keep one
    # entry per (start, target), preferring the one that knows the
    # POP_BLOCK body end.
    deduped = {}
    for region in regions:
        key = (region["start"], region["target"])
        existing = deduped.get(key)
        if existing is None or ("legacy" in region
                                and "legacy" not in existing):
            deduped[key] = region
    return list(deduped.values())


def _find_try(ctx, items, start, end, loop):
    if ctx.version and ctx.version < (3, 11):
        setups = sorted(
            (r for r in _legacy_regions(ctx)
             if r.get("legacy") in ("SETUP_FINALLY", "SETUP_EXCEPT")),
            key=lambda r: r["start"])
        if len(setups) > 1 and setups[1]["start"] < setups[0]["target"]:
            # Nested legacy handlers (try/except/finally compiles to
            # two setups before the first handler) are not rebuilt
            # yet; flat is honest.  A setup inside the handler is
            # the except-as cleanup and does not count.
            return None
    candidates = []
    for region in _all_regions(ctx):
        if region.get("lasti"):
            continue
        handler = ctx.handler(region["target"])
        if handler is None or handler["type"] not in ("except", "finally"):
            continue
        candidates.append((region["start"], -region["end"], region, handler))
    candidates.sort(key=lambda entry: (entry[0], entry[1]))
    # Nested try: the outer handler is reached through the inner
    # handler's cleanup chain, so its region body contains no items
    # of its own -- the body is the inner construct.
    for _s, _e, region, handler in candidates:
        if handler["type"] != "except":
            continue
        if any(region["start"] <= item[1] < region["end"]
               for item in items[start:end]):
            continue
        construct = _build_chain_try(ctx, items, start, end, loop,
                                     region, handler, candidates)
        if construct is not None:
            return construct
    for _s, _e, region, handler in candidates:
        construct = _build_try(ctx, items, start, end, loop,
                               region, handler)
        if construct is not None:
            return construct
    return None


def _build_chain_try(ctx, items, start, end, loop, region, handler,
                     candidates):
    key = (region["start"], region["end"], region["target"])
    if key in ctx.active_try:
        return None
    ctx.active_try.add(key)
    try:
        return _build_chain_try_inner(ctx, items, start, end, loop,
                                      region, handler, candidates)
    finally:
        ctx.active_try.discard(key)


def _build_chain_try_inner(ctx, items, start, end, loop, region, handler,
                           candidates):
    inner = None
    for _s, _e, other, other_handler in candidates:
        if other is region or other["target"] >= region["target"]:
            continue
        if other_handler["end_offset"] < region["start"] - 16:
            continue
        inner = _build_try(ctx, items, start, end, loop,
                           other, other_handler)
        if inner is not None:
            break
    if inner is None:
        return None
    as_names = {c["as_name"] for c in handler["clauses"] if c.get("as_name")}
    lines = ["try:"]
    lines.extend(_indent(inner.lines))
    for clause in handler["clauses"]:
        header = "except"
        if clause.get("star"):
            header += "*"
        if clause.get("type_expr"):
            header += " " + clause["type_expr"]
        if clause.get("as_name"):
            header += " as " + clause["as_name"]
        lines.append(header + ":")
        clause_items = _items_between(
            items, start, end, clause["body_start"] - 4,
            clause["body_end"])
        clause_items = _strip_cleanup(clause_items, as_names)
        lines.extend(_indent(
            render_items(ctx, clause_items, loop) or ["pass"]))
    if any("_exc_info" in line or "<?" in line for line in lines):
        return None
    handler_idx = _first_at_or_after(items, start, end, region["target"])
    end_idx = _first_at_or_after(items, handler_idx, end,
                                 handler["end_offset"])
    while end_idx < end and _is_synthetic(items[end_idx], as_names):
        end_idx += 1
    after_items = list(inner.after_items)
    return _Construct(inner.start_idx, end_idx, lines, after_items)


def _build_try(ctx, items, start, end, loop, region, handler):
    key = (region["start"], region["end"], region["target"])
    if key in ctx.active_try:
        return None
    ctx.active_try.add(key)
    try:
        return _build_try_inner(ctx, items, start, end, loop,
                                region, handler)
    finally:
        ctx.active_try.discard(key)


def _build_try_inner(ctx, items, start, end, loop, region, handler):
    body_idx = _first_at_or_after(items, start, end, region["start"])
    if body_idx >= end or items[body_idx][1] >= region["target"]:
        return None
    if _first_at_or_after(items, start, end, region["target"]) >= end:
        # No handler items in this range: this is a sub-range render
        # of the try body itself, not the construct.
        return None
    if not _top_level(items, start, end, body_idx):
        return None
    # A try inside a loop body is only structured when this range is
    # that loop body (loop context set); at the outer level its
    # handler sits after the loop and wrapping it would break
    # break/continue, so it stays flat there.
    if region.get("legacy") and any(
            item[0] == "for" and int(item[3] or 0) > region["start"]
            for item in items[start:body_idx]):
        return None
    body_end_idx = _first_at_or_after(items, body_idx, end, region["end"])
    handler_idx = _first_at_or_after(items, body_end_idx, end,
                                     region["target"])
    if handler_idx >= end and handler["type"] == "except":
        # Handler items may be entirely synthetic (empty except body);
        # that is still a construct, with pass as the body.
        if body_end_idx >= end:
            return None
    body_items = items[body_idx:body_end_idx]
    cont_items = items[body_end_idx:handler_idx]

    # Separate finally handler chained after an except handler.
    finally_handler = None
    if handler["type"] == "except":
        for other in _all_regions(ctx):
            if other.get("lasti"):
                continue
            if other["target"] <= region["target"]:
                continue
            if not (region["start"] <= other["start"]
                    <= handler["end_offset"] + 16):
                continue
            parsed = ctx.handler(other["target"])
            if parsed is not None and parsed["type"] == "finally" and \
                    [i for i in _items_between(
                        items, start, end, parsed["body_start"],
                        parsed["body_end"])
                     if i[0] == "stmt"
                     and not _CLEANUP_RE.match(i[2])
                     and not _DEL_RE.match(i[2])]:
                finally_handler = parsed
                break

    as_names = {c["as_name"] for c in handler["clauses"] if c.get("as_name")}
    else_items: List[Any] = []
    after_items: List[Any] = []
    finally_items: Optional[List[Any]] = None

    if handler["type"] == "finally":
        finally_items = _items_between(
            items, start, end, handler["body_start"], handler["body_end"])
        finally_items = _strip_cleanup(finally_items, as_names)
        split = _match_duplicate(cont_items, finally_items)
        if split is None:
            return None
        after_items = cont_items[split:]
    else:
        exits = [c["exit_target"] for c in handler["clauses"]
                 if c.get("exit_target") is not None and not c.get("star")]
        if finally_handler is not None:
            finally_items = _items_between(
                items, start, end, finally_handler["body_start"],
                finally_handler["body_end"])
            finally_items = _strip_cleanup(finally_items, as_names)
            if exits:
                jump = exits[0]
                else_items = [i for i in cont_items if i[1] < jump]
                rest = [i for i in cont_items if i[1] >= jump]
                split = _match_duplicate(rest, finally_items)
                if split is None:
                    return None
                after_items = rest[split:]
            else:
                split_at = _find_duplicate(cont_items, finally_items)
                if split_at is None:
                    return None
                else_items = cont_items[:split_at]
                after_items = cont_items[split_at + len(finally_items):]
        elif exits:
            jump = exits[0]
            if jump <= region["end"]:
                after_items = cont_items
            else:
                else_items = [i for i in cont_items if i[1] < jump]
                after_items = [i for i in cont_items if i[1] >= jump]
        else:
            # Every clause terminates (return/raise/break): code in
            # the continuation only runs when no exception was raised,
            # which is exactly an else clause.
            else_items = cont_items

    # Chain: an inner try whose cleanup leads into this handler.  The
    # region body is then the inner construct, not plain items.
    chain_lines = None
    if not body_items:
        return None

    lines = ["try:"]
    lines.extend(_indent(render_items(ctx, body_items, loop) or ["pass"]))
    for clause in handler["clauses"]:
        header = "except"
        if clause.get("star"):
            header += "*"
        if clause.get("type_expr"):
            header += " " + clause["type_expr"]
        if clause.get("as_name"):
            header += " as " + clause["as_name"]
        lines.append(header + ":")
        clause_items = _items_between(
            items, start, end, clause["body_start"] - 4,
            clause["body_end"])
        clause_items = [i for i in clause_items
                        if i[1] >= clause["body_start"] - 4
                        and not (i[0] == "if" and "_exc_info" in str(i[2]))]
        clause_items = _strip_cleanup(clause_items, as_names)
        lines.extend(_indent(
            render_items(ctx, clause_items, loop) or ["pass"]))
    if else_items:
        lines.append("else:")
        lines.extend(_indent(render_items(ctx, else_items, loop)
                             or ["pass"]))
    if finally_items is not None:
        lines.append("finally:")
        lines.extend(_indent(render_items(ctx, finally_items, loop)
                             or ["pass"]))
    if any("_exc_info" in line or "<?" in line for line in lines):
        return None

    end_offset = handler["end_offset"]
    if finally_handler is not None:
        end_offset = max(end_offset, finally_handler["end_offset"])
    end_idx = _first_at_or_after(items, handler_idx, end, end_offset)
    # Skip contiguous synthetic residue (cleanup pairs, bare __exit__,
    # the finally copy in the handler path).
    while end_idx < end and _is_synthetic(items[end_idx], as_names):
        end_idx += 1
    if finally_items is not None:
        finally_texts = set(_stmt_texts(finally_items))
        while end_idx < end and items[end_idx][0] == "stmt" and \
                items[end_idx][2] in finally_texts and \
                items[end_idx][1] < end_offset + 64:
            end_idx += 1
            while end_idx < end and _is_synthetic(items[end_idx], as_names):
                end_idx += 1
    return _Construct(body_idx, end_idx, lines, after_items)


def _match_duplicate(cont_items, finally_items) -> Optional[int]:
    """Length of the finally copy at the head of the continuation."""
    if not finally_items:
        return 0
    texts = _stmt_texts(finally_items)
    if _stmt_texts(cont_items[:len(finally_items)]) != texts:
        return None
    if any(item[0] != "stmt" for item in cont_items[:len(finally_items)]):
        return None
    return len(finally_items)


def _find_duplicate(cont_items, finally_items) -> Optional[int]:
    texts = _stmt_texts(finally_items)
    for at in range(0, len(cont_items) - len(finally_items) + 1):
        if _stmt_texts(cont_items[at:at + len(finally_items)]) == texts:
            return at
    return None


def _find_with(ctx, items, start, end, loop):
    for region in sorted(_all_regions(ctx), key=lambda r: r["start"]):
        handler = ctx.handler(region["target"])
        if handler is None or handler["type"] != "with":
            continue
        construct = _build_with(ctx, items, start, end, loop,
                                region, handler)
        if construct is not None:
            return construct
    return None


def _build_with(ctx, items, start, end, loop, region, handler):
    body_idx = _first_at_or_after(items, start, end, region["start"])
    if body_idx <= start or body_idx > end:
        return None
    enter_idx = body_idx - 1
    enter = items[enter_idx]
    if enter[0] != "stmt" or not _top_level(items, start, end, enter_idx):
        return None
    match = _ENTER_RE.match(enter[2])
    legacy = region.get("legacy") == "SETUP_WITH"
    if match:
        as_name, manager = match.group(1), match.group(2)
    elif legacy:
        assign = re.match(r"^([A-Za-z_]\w*) = (.+)$", enter[2])
        if assign:
            as_name, manager = assign.group(1), assign.group(2)
        else:
            as_name, manager = None, enter[2]
    else:
        return None
    if "<?" in manager or "_exc_info" in manager:
        return None
    # A second enter directly before this one is a nested/multiple
    # with, which stays flat rather than being half-rebuilt.
    if enter_idx > start and items[enter_idx - 1][0] == "stmt" and \
            _ENTER_RE.match(items[enter_idx - 1][2]):
        return None
    if region.get("legacy") and any(
            item[0] == "for" and int(item[3] or 0) > region["start"]
            for item in items[start:body_idx]):
        return None
    body_end_idx = _first_at_or_after(items, body_idx, end, region["end"])
    handler_idx = _first_at_or_after(items, body_end_idx, end,
                                     region["target"])
    body_items = items[body_idx:body_end_idx]
    cont_items = items[body_end_idx:handler_idx]
    after_items = cont_items
    if cont_items and cont_items[0][0] == "stmt" and (
            cont_items[0][2] in _SYNTHETIC_STMT
            or _EXIT_RE.match(cont_items[0][2])):
        after_items = cont_items[1:]
    header = "with " + manager
    if as_name:
        header += " as " + as_name
    lines = [header + ":"]
    lines.extend(_indent(render_items(ctx, body_items, loop) or ["pass"]))
    if any("_exc_info" in line or "<?" in line for line in lines):
        return None
    end_idx = _first_at_or_after(items, handler_idx, end,
                                 handler["end_offset"])
    while end_idx < end and _is_synthetic(items[end_idx], set()):
        end_idx += 1
    return _Construct(enter_idx, end_idx, lines, after_items)


def _find_construct(ctx, items, start, end, loop):
    found = []
    for finder in (_find_try, _find_with, _find_match, _find_while):
        try:
            construct = finder(ctx, items, start, end, loop)
        except Exception:
            construct = None
        if construct is not None:
            found.append(construct)
    if not found:
        return None
    return min(found, key=lambda c: c.start_idx)




# ---------------------------------------------------------------------------
# Match statements
# ---------------------------------------------------------------------------

def _literal_text(instr):
    if instr.opname == "LOAD_CONST":
        return repr(instr.argval)
    if instr.opname == "LOAD_SMALL_INT":
        return repr(int(instr.arg or 0))
    if instr.opname == "LOAD_COMMON_CONSTANT":
        return str(instr.argrepr)
    return None


def _element_pattern(ctx, index, fail_offset):
    """One sub-pattern on the stack top; (text, next_index) or None."""
    instrs = ctx.instrs
    index = _skip(instrs, index, ("NOT_TAKEN", "NOP"))
    if index >= len(instrs):
        return None
    instr = instrs[index]
    if instr.opname.startswith("STORE_") and isinstance(instr.argval, str):
        return instr.argval, index + 1
    if instr.opname == "POP_TOP":
        return "_", index + 1
    # Literal / value pattern: <expr>; COMPARE_OP ==; POP_JUMP_IF_FALSE
    for probe in range(index, min(len(instrs), index + 8)):
        if instrs[probe].opname == "COMPARE_OP" and \
                probe + 1 < len(instrs) and \
                instrs[probe + 1].opname.startswith("POP_JUMP"):
            expr = ctx.expr_from_slice(index, probe)
            if expr and "<?" not in expr:
                return expr, probe + 2
            return None
        if instrs[probe].opname in ("STORE_FAST", "POP_TOP", "RETURN_VALUE",
                                    "RETURN_CONST", "MATCH_SEQUENCE",
                                    "MATCH_MAPPING", "MATCH_CLASS"):
            break
    return None


def _elements(ctx, probe, count):
    """``count`` sub-patterns; STORE_FAST_STORE_FAST binds two at once."""
    instrs = ctx.instrs
    elements, captures = [], []
    while len(elements) < count:
        if probe < len(instrs) and \
                instrs[probe].opname == "STORE_FAST_STORE_FAST" and \
                isinstance(instrs[probe].argval, tuple) and \
                len(instrs[probe].argval) == 2 and \
                len(elements) + 2 <= count:
            for name in instrs[probe].argval:
                elements.append(name)
                captures.append(name)
            probe += 1
            continue
        parsed = _element_pattern(ctx, probe, None)
        if parsed is None:
            return None
        text, probe = parsed
        elements.append(text)
        if re.fullmatch(r"[A-Za-z_]\w*", text) and text != "_":
            captures.append(text)
    return elements, captures, probe


def _parse_pattern(ctx, index):
    """Parse one case pattern at ``index``.

    Returns dict(pattern, body_index, fail_offset, captures) or None.
    ``fail_offset`` is where control goes when the pattern does not
    match (cleanup + next case), or None for capture/wildcard.
    """
    instrs = ctx.instrs
    probe = index
    if probe < len(instrs) and instrs[probe].opname == "COPY" and \
            int(instrs[probe].arg or 0) == 1:
        probe += 1
    if probe >= len(instrs):
        return None
    instr = instrs[probe]

    # Capture / wildcard (last case): STORE name, or NOP/POP_TOP.
    if instr.opname.startswith("STORE_") and isinstance(instr.argval, str) \
            and probe == index:
        return {"pattern": instr.argval, "body_index": probe + 1,
                "fail_offset": None, "captures": [instr.argval]}
    if instr.opname in ("NOP",) and probe == index:
        return {"pattern": "_", "body_index": probe + 1,
                "fail_offset": None, "captures": []}

    # Singleton: COPY; POP_JUMP_IF_NOT_NONE / IS_OP form.
    if instr.opname in ("POP_JUMP_IF_NOT_NONE", "POP_JUMP_IF_NONE"):
        body = _skip(instrs, probe + 1, ("NOT_TAKEN", "NOP", "POP_TOP"))
        return {"pattern": "None", "body_index": body,
                "fail_offset": instr.argval, "captures": []}

    # Literal / value pattern.
    if instr.opname not in ("MATCH_SEQUENCE", "MATCH_MAPPING",
                            "MATCH_CLASS"):
        for scan in range(probe, min(len(instrs), probe + 10)):
            if instrs[scan].opname in ("COMPARE_OP", "IS_OP") and \
                    scan + 1 < len(instrs) and \
                    instrs[scan + 1].opname.startswith("POP_JUMP"):
                expr = ctx.expr_from_slice(probe, scan)
                if not expr or "<?" in expr:
                    return None
                body = _skip(instrs, scan + 2,
                             ("NOT_TAKEN", "NOP", "POP_TOP"))
                return {"pattern": expr, "body_index": body,
                        "fail_offset": instrs[scan + 1].argval,
                        "captures": []}
            if instrs[scan].opname in ("STORE_FAST", "RETURN_VALUE",
                                       "RETURN_CONST", "POP_TOP"):
                break
        return None

    kind = instr.opname
    probe += 1
    if probe >= len(instrs) or not instrs[probe].opname.startswith(
            "POP_JUMP"):
        return None
    fail_offset = instrs[probe].argval
    probe = _skip(instrs, probe + 1, ("NOT_TAKEN", "NOP"))

    if kind == "MATCH_CLASS":
        # Class pattern was already consumed above? No: MATCH_CLASS
        # follows the class load, handled by the caller scan; here
        # ``instr`` is MATCH_CLASS only when the class expression was
        # part of the pattern slice, which _find_match arranges.
        return None

    # Sequence / mapping length check: GET_LEN; const; compare; jump.
    length = None
    exact = False
    if probe < len(instrs) and instrs[probe].opname == "GET_LEN":
        if probe + 3 >= len(instrs):
            return None
        length = instrs[probe + 1].argval
        if not isinstance(length, int):
            length = instrs[probe + 1].arg
        compare = instrs[probe + 2]
        exact = "==" in str(compare.argrepr) or int(compare.arg or 0) % 16 == 2
        if not instrs[probe + 3].opname.startswith("POP_JUMP"):
            return None
        fail_offset = instrs[probe + 3].argval
        probe = _skip(instrs, probe + 4, ("NOT_TAKEN", "NOP"))

    if kind == "MATCH_SEQUENCE":
        if length == 0:
            body = _skip(instrs, probe, ("POP_TOP",))
            return {"pattern": "[]", "body_index": body,
                    "fail_offset": fail_offset, "captures": []}
        if probe >= len(instrs) or instrs[probe].opname not in (
                "UNPACK_SEQUENCE", "UNPACK_EX"):
            return None
        unpack = instrs[probe]
        probe += 1
        if unpack.opname == "UNPACK_EX":
            before, after = int(unpack.arg or 0) & 0xFF, \
                int(unpack.arg or 0) >> 8
            names = []
            while len(names) < before + after + 1:
                if probe >= len(instrs) or not instrs[probe].opname.startswith(
                        "STORE_"):
                    return None
                if isinstance(instrs[probe].argval, tuple):
                    names.extend(instrs[probe].argval)
                else:
                    names.append(instrs[probe].argval)
                probe += 1
            if len(names) != before + after + 1:
                return None
            elements = [("*" + name if pos == before else name)
                        for pos, name in enumerate(names)]
            body = _skip(instrs, probe, ("POP_TOP",))
            return {"pattern": "[%s]" % ", ".join(elements),
                    "body_index": body, "fail_offset": fail_offset,
                    "captures": names}
        count = int(unpack.arg or 0)
        parsed = _elements(ctx, probe, count)
        if parsed is None:
            return None
        elements, captures, probe = parsed
        body = _skip(instrs, probe, ("POP_TOP",))
        return {"pattern": "[%s]" % ", ".join(elements),
                "body_index": body, "fail_offset": fail_offset,
                "captures": captures}

    # MATCH_MAPPING
    keys = []
    if probe < len(instrs) and instrs[probe].opname == "LOAD_CONST" and \
            isinstance(instrs[probe].argval, tuple):
        keys = list(instrs[probe].argval)
        probe += 1
        if probe >= len(instrs) or instrs[probe].opname != "MATCH_KEYS":
            return None
        probe += 1
        probe = _skip(instrs, probe, ("COPY",))
        if probe >= len(instrs) or not instrs[probe].opname.startswith(
                "POP_JUMP"):
            return None
        # Failure cleanup sits before the next case; the outer fail
        # offset (mapping/length check) is the next case itself.
        probe = _skip(instrs, probe + 1, ("NOT_TAKEN", "NOP"))
        if probe >= len(instrs) or instrs[probe].opname != "UNPACK_SEQUENCE":
            return None
        probe += 1
    # Collect stores / literal checks until the subject POP_TOP that
    # precedes the body (or a guard).  **rest machinery (BUILD_MAP /
    # DICT_UPDATE / DELETE_SUBSCR) is recognised by its stores.
    stores, literals = [], []
    scan = probe
    body = None
    while scan < len(instrs) and scan < probe + 32:
        opname = instrs[scan].opname
        if opname.startswith("STORE_") and isinstance(
                instrs[scan].argval, (str, tuple)):
            if isinstance(instrs[scan].argval, tuple):
                stores.extend(instrs[scan].argval)
            else:
                stores.append(instrs[scan].argval)
            scan += 1
            continue
        if opname in ("SWAP", "BUILD_MAP", "DICT_UPDATE", "DELETE_SUBSCR",
                      "COPY", "UNPACK_SEQUENCE", "NOT_TAKEN", "NOP"):
            scan += 1
            continue
        if opname == "POP_TOP":
            # Subject pop: body follows unless another POP_TOP.
            body = _skip(instrs, scan, ("POP_TOP",))
            break
        parsed = _element_pattern(ctx, scan, fail_offset)
        if parsed is None:
            return None
        text, scan = parsed
        literals.append(text)
    if body is None:
        return None
    rest_name = None
    values = []
    if len(stores) == len(keys) + 1:
        rest_name, value_stores = stores[0], stores[1:]
    elif len(stores) == len(keys):
        value_stores = stores
    elif len(stores) == 1 and not keys:
        rest_name, value_stores = stores[0], []
    else:
        return None
    literal_iter = iter(literals)
    store_iter = iter(value_stores)
    captures = []
    for key in keys:
        # A literal check consumes the value instead of a store; the
        # order in the instruction stream is key order.
        values.append((key, None))
    # Rebuild in key order: literals and stores were collected in
    # stream order, which is key order for the shapes we accept when
    # only one kind is present; mixed shapes fall back.
    if literals and value_stores:
        return None
    parts = []
    for pos, key in enumerate(keys):
        if literals:
            value = literals[pos] if pos < len(literals) else "_"
        elif pos < len(value_stores):
            value = value_stores[pos]
            captures.append(value)
        else:
            value = "_"
        parts.append("%r: %s" % (key, value))
    if rest_name:
        parts.append("**" + rest_name)
        captures.append(rest_name)
    return {"pattern": "{%s}" % ", ".join(parts), "body_index": body,
            "fail_offset": fail_offset, "captures": captures}


def _parse_class_pattern(ctx, index):
    """case ClassName(sub, attr=sub): COPY; load class; const attrs;
    MATCH_CLASS n_pos; COPY; POP_JUMP_IF_NONE; UNPACK; elements."""
    instrs = ctx.instrs
    probe = index
    if instrs[probe].opname == "COPY":
        probe += 1
    match_at = None
    for scan in range(probe, min(len(instrs), probe + 8)):
        if instrs[scan].opname == "MATCH_CLASS":
            match_at = scan
            break
    if match_at is None or match_at - probe < 2:
        return None
    attrs_instr = instrs[match_at - 1]
    if attrs_instr.opname != "LOAD_CONST" or not isinstance(
            attrs_instr.argval, tuple):
        return None
    class_expr = ctx.expr_from_slice(probe, match_at - 1)
    if not class_expr or "<?" in class_expr:
        return None
    positional = int(instrs[match_at].arg or 0)
    attrs = list(attrs_instr.argval)
    probe = _skip(instrs, match_at + 1, ("COPY",))
    if probe >= len(instrs) or not instrs[probe].opname.startswith(
            "POP_JUMP"):
        return None
    fail_offset = instrs[probe].argval
    probe = _skip(instrs, probe + 1, ("NOT_TAKEN", "NOP"))
    count = positional + len(attrs)
    elements, captures = [], []
    if count:
        if probe >= len(instrs) or instrs[probe].opname != \
                "UNPACK_SEQUENCE":
            return None
        probe += 1
        parsed = _elements(ctx, probe, count)
        if parsed is None:
            return None
        elements, captures, probe = parsed
    body = _skip(instrs, probe, ("POP_TOP",))
    parts = elements[:positional] + [
        "%s=%s" % (attr, elements[positional + pos])
        for pos, attr in enumerate(attrs)]
    return {"pattern": "%s(%s)" % (class_expr, ", ".join(parts)),
            "body_index": body, "fail_offset": fail_offset,
            "captures": captures}


def _find_match(ctx, items, start, end, loop):
    instrs = ctx.instrs
    for index in range(len(instrs)):
        if index in ctx.active_match:
            continue
        instr = instrs[index]
        is_copy = instr.opname == "COPY" and int(instr.arg or 0) == 1
        if not is_copy and instr.opname not in (
                "MATCH_SEQUENCE", "MATCH_MAPPING"):
            continue
        construct = _build_match(ctx, items, start, end, loop, index)
        if construct is not None:
            return construct
    return None


def _build_match(ctx, items, start, end, loop, pattern_index):
    instrs = ctx.instrs
    # Subject expression: the slice immediately before the first
    # pattern, longest slice that balances to one expression without
    # crossing a statement boundary (stores/pops yield statements in
    # the slice builder and are rejected there).
    subject = None
    subject_start = None
    for begin in range(max(0, pattern_index - 16), pattern_index):
        expr = ctx.expr_from_slice(begin, pattern_index)
        if expr and "<?" not in expr and "_exc_info" not in expr:
            subject, subject_start = expr, begin
            break
    if subject is None:
        return None
    start_idx = _first_at_or_after(
        items, start, end, instrs[subject_start].offset)
    if start_idx >= end or not _top_level(items, start, end, start_idx):
        return None
    # The first item of the construct must belong to the match, not
    # to a preceding statement that merely starts after the subject.
    if items[start_idx][1] < instrs[pattern_index].offset and \
            items[start_idx][0] == "stmt" and \
            subject not in items[start_idx][2]:
        # Subject built by a statement we would swallow; fall back.
        if items[start_idx][1] <= instrs[subject_start].offset:
            return None

    cases = []
    index = pattern_index
    match_end = None
    seen = set()
    while index is not None and index < len(instrs) and index not in seen:
        seen.add(index)
        parsed = _parse_class_pattern(ctx, index) or \
            _parse_pattern(ctx, index)
        if parsed is None:
            return None
        body_index = parsed["body_index"]
        fail_offset = parsed["fail_offset"]
        next_index = None
        if fail_offset is not None:
            fail_index = ctx.index_at(fail_offset)
            if fail_index is None:
                return None
            next_index = _skip(instrs, fail_index,
                               ("POP_TOP", "NOT_TAKEN"))
            body_end_offset = instrs[next_index].offset \
                if next_index < len(instrs) else fail_offset
        else:
            body_end_offset = match_end if match_end is not None \
                else _code_end(ctx)
        # Guard: <expr>; POP_JUMP_IF_FALSE next-case, right after the
        # pattern and before the body.
        guard = None
        if fail_offset is not None:
            for scan in range(body_index,
                              min(len(instrs), body_index + 16)):
                if instrs[scan].opname.startswith("POP_JUMP") and \
                        instrs[scan].argval in (
                            fail_offset,
                            instrs[next_index].offset
                            if next_index is not None
                            and next_index < len(instrs) else None):
                    expr = ctx.expr_from_slice(body_index, scan)
                    if expr and "<?" not in expr:
                        guard = expr
                        body_index = _skip(instrs, scan + 1,
                                           ("NOT_TAKEN", "NOP"))
                    break
                if instrs[scan].opname in ("STORE_FAST", "POP_TOP",
                                           "RETURN_VALUE", "RETURN_CONST"):
                    break
        body_start_offset = instrs[body_index].offset \
            if body_index < len(instrs) else _code_end(ctx)
        # A jump at the end of the case body goes to the match end.
        for scan in range(body_index, len(instrs)):
            if instrs[scan].offset >= body_end_offset:
                break
            if instrs[scan].opname in ("JUMP_FORWARD", "JUMP") and \
                    isinstance(instrs[scan].argval, int) and \
                    instrs[scan].argval >= body_end_offset:
                match_end = instrs[scan].argval
                body_end_offset = instrs[scan].offset
                break
        # Statement offsets are attributed to the first instruction
        # that built them, which can be the subject POP_TOP just
        # before the body; widen the window back to the pattern and
        # strip the pattern residue below.
        upper = body_end_offset
        if fail_offset is not None:
            upper = min(upper, fail_offset)
        body_items = _items_between(
            items, start, end,
            max(instrs[index].offset, body_start_offset - 24),
            upper)
        body_items = [item for item in body_items
                      if item[0] == "stmt"
                      or item[1] >= body_start_offset]
        body_items = _strip_match_residue(
            body_items, subject, parsed["captures"])
        cases.append((parsed["pattern"], guard, body_items,
                      (index, body_index)))
        if fail_offset is None:
            break
        index = next_index
        if index is not None and index < len(instrs) and (
                instrs[index].opname in ("RETURN_VALUE", "RETURN_CONST")
                or (instrs[index].opname == "LOAD_CONST"
                    and instrs[index].argval is None
                    and index + 1 < len(instrs)
                    and instrs[index + 1].opname == "RETURN_VALUE")):
            # Implicit return None after the last case.
            match_end = instrs[index].offset
            break
    if len(cases) < 2:
        return None
    lines = ["match %s:" % subject]
    machinery = set()
    for _pattern, _guard, _body, (lo, hi) in cases:
        machinery.update(range(lo, hi))
    ctx.active_match.update(machinery)
    try:
        for pattern, guard, body_items, _machinery in cases:
            header = "case " + pattern
            if guard:
                header += " if " + guard
            lines.append("    " + header + ":")
            lines.extend(_indent(_indent(
                render_items(ctx, body_items, loop) or ["pass"])))
    finally:
        ctx.active_match.difference_update(machinery)
    if any("_exc_info" in line or "<?" in line for line in lines):
        return None
    if match_end is not None:
        end_idx = _first_at_or_after(items, start_idx, end, match_end)
    else:
        end_idx = end
    return _Construct(start_idx, end_idx, lines, [])


def _strip_match_residue(body_items, subject, captures):
    kept = []
    for item in body_items:
        if item[0] == "if" and "_exc_info" in str(item[2]):
            continue
        if item[0] == "stmt":
            text = item[2]
            if text == subject:
                continue
            if re.search(r"_u\d+(_\w+)?\b", text) and (
                    "=" in text or text.startswith("_u")):
                continue
            if any(text.startswith(name + " = (") and
                   text.rstrip().endswith(",)") for name in captures):
                continue
            if "<?" in text:
                continue
        kept.append(item)
    return kept



def _guard_condition(item):
    text, sense = str(item[2]).strip(), item[4]
    if sense == "true":
        return "not (%s)" % text
    if sense == "none":
        return "(%s) is not None" % text
    if sense == "not_none":
        return "(%s) is None" % text
    return text


def _while_terminates(guards, body_items):
    """Evidence the guard can change: walrus/call in a guard, or the
    body assigns a name the guard reads.  Without it the shape is
    nested ifs under a for-loop continue, not a while."""
    import re
    guard_text = " ".join(str(guard[2]) for guard in guards)
    if ":=" in guard_text or "(" in guard_text:
        return True
    names = set(re.findall(r"[A-Za-z_]\w*", guard_text))
    for item in body_items:
        if item[0] != "stmt":
            continue
        match = re.match(r"\s*([A-Za-z_]\w*)\s*(?:[-+*/%]?=|:=)",
                         str(item[2]))
        if match and match.group(1) in names:
            return True
    return False


def _find_while(ctx, items, start, end, loop):
    """while with a compound guard duplicated at the bottom.

    ``while A and B:`` and ``while B if A else None:`` compile to a
    sequence of conditional jumps at the top, the body, the same
    jumps repeated, and a jump back to the body.  The single-guard
    form is already rebuilt by the if/for block pass; this handles
    the multi-guard form, preserving short-circuit order (and any
    walrus side effect) with ``while A and B:``.
    """
    for index in range(start, end):
        if items[index][0] != "if" or not _top_level(
                items, start, end, index):
            continue
        guards = []
        probe = index
        while probe < end and items[probe][0] == "if" and \
                "_exc_info" not in str(items[probe][2]):
            guards.append(items[probe])
            probe += 1
        if len(guards) < 2:
            continue
        while probe < end and items[probe][0] == "jump" and \
                items[probe][4] == "fwd":
            probe += 1
        body_start = probe
        if body_start >= end:
            continue
        body_offset = items[body_start][1]
        # Find the repeated guard sequence followed by a jump back.
        for repeat in range(body_start + 1, end - len(guards)):
            if any(items[repeat + k][0] != "if" or
                   items[repeat + k][2] != guards[k][2] or
                   items[repeat + k][4] != guards[k][4]
                   for k in range(len(guards))):
                continue
            jump_at = repeat + len(guards)
            if jump_at >= end or items[jump_at][0] != "jump" or \
                    items[jump_at][4] != "back":
                continue
            try:
                target = int(items[jump_at][3])
            except (TypeError, ValueError):
                continue
            if target > body_offset:
                continue
            if loop is not None and target <= loop.get("head", -1):
                continue
            body_items = items[body_start:repeat]
            if not any(item[0] in ("stmt", "for")
                       for item in body_items):
                continue
            if any(item[0] == "jump" and item[4] == "back"
                   for item in body_items):
                continue
            if not _while_terminates(guards, body_items):
                continue
            condition = " and ".join(
                _guard_condition(guard) for guard in guards)
            if "<?" in condition:
                continue
            lines = ["while %s:" % condition]
            lines.extend(_indent(
                render_items(ctx, body_items,
                             {"head": guards[0][1],
                              "end": int(guards[0][3] or 0)})
                or ["pass"]))
            return _Construct(index, jump_at + 1, lines, [])
        # 3.14 form: the body jumps back to the top test instead of
        # repeating it at the bottom.
        for jump_at in range(body_start + 1, end):
            if items[jump_at][0] != "jump" or items[jump_at][4] != "back":
                continue
            try:
                target = int(items[jump_at][3])
            except (TypeError, ValueError):
                continue
            if target > guards[0][1]:
                continue
            if loop is not None and target <= loop.get("head", -1):
                continue
            body_items = items[body_start:jump_at]
            # A real body has statements; a lone jump back is a
            # for-loop continue under nested ifs, not a while body.
            if not any(item[0] in ("stmt", "for")
                       for item in body_items):
                continue
            if any(item[0] == "jump" and item[4] == "back"
                   for item in body_items):
                continue
            if not _while_terminates(guards, body_items):
                continue
            condition = " and ".join(
                _guard_condition(guard) for guard in guards)
            if "<?" in condition:
                continue
            lines = ["while %s:" % condition]
            lines.extend(_indent(
                render_items(ctx, body_items,
                             {"head": guards[0][1],
                              "end": int(guards[0][3] or 0)})
                or ["pass"]))
            return _Construct(index, jump_at + 1, lines, [])
    return None

# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def render_items(ctx_raw, items, loop=None) -> List[str]:
    ctx = ctx_raw if isinstance(ctx_raw, _Context) else _Context(ctx_raw)
    if not items:
        return []
    return render_block(ctx, items, 0, len(items), loop)


def render_block(ctx_raw, items, start, end, loop=None) -> Optional[List[str]]:
    """Structured lines for items[start:end], or None to fall back."""
    ctx = ctx_raw if isinstance(ctx_raw, _Context) else _Context(ctx_raw)
    depth = getattr(ctx, "_depth", 0)
    if depth > 40:
        return ctx.build_block(items, start, end, loop)
    ctx._depth = depth + 1
    try:
        return _render_block(ctx, items, start, end, loop)
    finally:
        ctx._depth = depth


def _filter_residue(ctx, chunk):
    """Drop handler residue from a flat chunk.

    Synthetic cleanup pairs, bare ``__exit__`` loads and the duplicated
    finally copy in the handler path are compiler machinery, not
    source statements; emitting them flat would run them twice.
    """
    as_names = set()
    finally_ranges = []
    for region in _all_regions(ctx):
        handler = ctx.handler(region["target"])
        if handler is None:
            continue
        as_names.update(c["as_name"] for c in handler["clauses"]
                        if c.get("as_name"))
        if handler["type"] == "finally":
            finally_ranges.append(
                (handler["body_start"], handler["body_end"]))
    kept = []
    seen_texts = set()
    terminated = False
    for item in chunk:
        if item[0] == "stmt":
            if _is_synthetic(item, as_names):
                continue
            if item[2] in seen_texts and terminated:
                # Duplicated finally copy after the return it guards.
                continue
            seen_texts.add(item[2])
            if item[2].startswith(("return", "raise")):
                terminated = True
        kept.append(item)
    return kept


def _render_block(ctx, items, start, end, loop):
    lines: List[str] = []
    index = start
    while index < end:
        construct = _find_construct(ctx, items, index, end, loop)
        if construct is None:
            chunk = _filter_residue(ctx, items[index:end])
            lines.extend(ctx.build_block(chunk, 0, len(chunk), loop))
            break
        if construct.start_idx > index:
            chunk = _filter_residue(ctx, items[index:construct.start_idx])
            lines.extend(ctx.build_block(chunk, 0, len(chunk), loop))
            index = construct.start_idx
            continue
        lines.extend(construct.lines)
        rest = list(construct.after_items) + list(items[construct.end_idx:end])
        if rest:
            lines.extend(render_items(ctx, rest, loop))
        break
    return lines
