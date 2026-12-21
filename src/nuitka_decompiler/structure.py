"""Control-flow structuring: basic blocks -> structured Python lines.

Stdlib only.  This module is deliberately conservative: when a CFG cannot
be rebuilt as structured Python *safely* it returns ``None`` with a named
reason instead of forcing a shape (no invented ``goto`` removal, no dropped
branches).  Every block must be emitted exactly once.

Input contract
--------------
``blocks`` is a list of dicts::

    {"addr": int,
     "stmts": [str, ...],
     "terminator": {"kind": "jump" | "cond" | "return" | "fallthrough",
                    "target": int | None,
                    "cond": str | None,
                    "invert": bool}}

Assumptions (documented, relied upon):

* The first block in the list is the entry block.
* List order is layout order: the implicit fallthrough successor of a
  ``cond`` block (and of a ``fallthrough`` block without a target) is the
  next block in the list.  Falling off the end of the list means leaving
  the function body.
* ``cond`` means: if the effective condition holds, jump to ``target``,
  otherwise fall through to the next block.  The effective condition is
  ``cond`` when ``invert`` is false and ``not (cond)`` when it is true.
* ``stmts`` are single Python statement lines without indentation.  A
  ``return`` block whose stmts contain no ``return`` line gets a bare
  ``return`` appended.
* ``try``/``except`` are *never* invented from ordinary branches.  They are
  only built from explicit structural marker comments in ``stmts``:

  - a block containing ``# try:`` (statements after the marker are the
    first try-body statements; the block then jumps/falls through to the
    rest of the try body, to the first clause block, or directly to the
    merge block skipping the clause blocks),
  - clause blocks containing ``# except X:`` / ``# except X as e:`` /
    ``# except:`` / ``# finally:`` (statements after the marker are the
    handler; the block jumps to the merge, returns, or falls through to
    the next clause / merge),
  - optionally a merge block containing ``# end try:``.  Nested ``try``
    markers require an ``# end try:`` merge block so clause ownership is
    unambiguous.  A single block may also contain ``# try:`` ... 
    ``# except X:`` with the merge as its successor.

* ``for`` is only produced from a clear iterator pattern, otherwise the
  loop stays ``while``:

  - an explicit ``# for <target> in <iterable>:`` marker statement in the
    loop-header block, or
  - header statement ``x = next(it)`` / ``x = next(it, <sentinel>)`` /
    ``x = next(it, None)`` together with an earlier emitted
    ``it = iter(<iterable>)`` and an exhaustion condition (mentions the
    sentinel, ``is not None`` for the ``None`` default, ``has_next``, or
    ``True``).  This ``for`` is approximate: exhaustion handling of the
    original iterator protocol is represented by the ``for`` itself.

Supported constructs: sequences, ``if`` / ``if``-``else`` / ``elif`` chains
(guard branches that return/break/continue are flattened, and a flattened
guard followed by another conditional becomes ``elif``), nested ``if``,
``while`` (back edge to a condition header; header statements are kept
inside a ``while True`` + break-check so they run every iteration),
``while True`` loops whose condition sits at the bottom (do-while shape),
approximate ``for`` as above, ``break`` / ``continue``, early ``return``,
and marker-driven ``try``/``except``/``finally``.

Loops are detected with dominators + back edges (natural loops).  If
merges are the nearest common reachable node of both branches and must be
dominated by the condition (or be an enclosing merge / loop escape);
anything else is rejected as a cross jump.  Size, step and nesting limits
guard against hangs on pathological input.
"""

from __future__ import annotations

import ast
import re
from collections import deque

__all__ = ["structure_blocks", "structure_blocks_detailed",
           "structure_metric", "STRUCTURE_METRIC_DEFINITION"]

_MAX_BLOCKS = 2000
_MAX_STMTS = 50000
_MAX_STEPS = 400000
_MAX_DEPTH = 300

_TRY_RE = re.compile(r"^#\s*try\s*:$")
_EXCEPT_RE = re.compile(r"^#\s*except(?:\s+(.+?))?\s*:$")
_FINALLY_RE = re.compile(r"^#\s*finally\s*:$")
_END_TRY_RE = re.compile(r"^#\s*end\s+try\s*:$")
_FOR_MARKER_RE = re.compile(r"^#\s*for\s+(.+?)\s+in\s+(.+?)\s*:$")
_NEXT_RE = re.compile(
    r"^([A-Za-z_][\w]*(?:\s*,\s*[A-Za-z_][\w]*)*)\s*=\s*next\(\s*"
    r"([A-Za-z_][\w]*)\s*(?:,\s*(.+?)\s*)?\)$"
)
_ITER_RE = re.compile(r"^([A-Za-z_][\w]*)\s*=\s*iter\(\s*(.+?)\s*\)$")


class _StructureError(Exception):
    """Raised with a named reason when structuring is not safe."""


def _fail(reason):
    raise _StructureError(reason)


def _negate(cond):
    c = cond.strip()
    if c == "True":
        return "False"
    if c == "False":
        return "True"
    if c.startswith("not "):
        rest = c[4:].strip()
        # Strip one pair of parentheses wrapping the whole expression.
        if rest.startswith("(") and rest.endswith(")"):
            depth = 0
            wraps = True
            for i, ch in enumerate(rest):
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0 and i != len(rest) - 1:
                        wraps = False
                        break
            if wraps:
                rest = rest[1:-1].strip()
        return rest
    return "not (%s)" % c


def _indent(lines):
    return ["    " + line if line.strip() else line for line in lines]


def _body(lines):
    return _indent(lines) if lines else ["    pass"]


def _is_single_if(lines):
    if not lines or not re.match(r"^if .+:$", lines[0]):
        return False
    for line in lines[1:]:
        if line.startswith(" ") or re.match(r"^(elif .+|else):$", line):
            continue
        return False
    return True


class _Block:
    __slots__ = ("addr", "stmts", "kind", "target", "cond", "invert", "index")

    def __init__(self, addr, stmts, kind, target, cond, invert, index):
        self.addr = addr
        self.stmts = stmts
        self.kind = kind
        self.target = target
        self.cond = cond
        self.invert = invert
        self.index = index


class _Loop:
    __slots__ = ("header", "exit")

    def __init__(self, header, exit_addr):
        self.header = header
        self.exit = exit_addr


class _Result:
    __slots__ = ("lines", "end", "end_node")

    def __init__(self, lines, end, end_node=None):
        self.lines = lines
        self.end = end  # "stop" (reached a stop node) or "exit" (left region)
        self.end_node = end_node


def _marker_kind(stmt):
    s = stmt.strip()
    if _TRY_RE.match(s):
        return "try"
    if _EXCEPT_RE.match(s):
        return "except"
    if _FINALLY_RE.match(s):
        return "finally"
    if _END_TRY_RE.match(s):
        return "end_try"
    return None


class _Structurer:
    def __init__(self, blocks):
        self.blocks = blocks  # list[_Block] in layout order
        self.by_addr = {b.addr: b for b in blocks}
        self.entry = blocks[0].addr
        self.visited = set()
        self.constructs = {"if": 0, "while": 0, "for": 0, "try": 0,
                           "break": 0, "continue": 0}
        self.steps = 0
        self.depth = 0
        self.emitted_stmts = []  # plain stmts emitted so far, in order
        self._reach_cache = {}

        # Real successors (None = leaves the body).
        self.succ = {}
        for i, b in enumerate(blocks):
            fall = blocks[i + 1].addr if i + 1 < len(blocks) else None
            if b.kind == "jump":
                succ = [b.target]
            elif b.kind == "cond":
                succ = [b.target, fall]
            elif b.kind == "return":
                succ = []
            else:  # fallthrough
                succ = [b.target if b.target is not None else fall]
            # Dedupe, keep order, drop the leave-body marker for graph work
            # but remember it separately where needed.
            seen = []
            for s in succ:
                if s not in seen:
                    seen.append(s)
            self.succ[b.addr] = seen
        self.preds = {b.addr: [] for b in blocks}
        for b in blocks:
            for s in self.succ[b.addr]:
                if s is not None:
                    self.preds[s].append(b.addr)

        # Pseudo edges try -> clause blocks, only for reachability and
        # dominators (exception edges are not in the CFG proper).
        self.pseudo_succ = {b.addr: [] for b in blocks}
        for b in blocks:
            if any(_marker_kind(s) == "try" for s in b.stmts):
                clauses, _ = self._scan_clauses(b.addr)
                self.pseudo_succ[b.addr] = list(clauses)

        self._check_reachable()
        self.dom = self._dominators()
        self.back_edges = self._find_back_edges()

    # -- graph helpers ----------------------------------------------------

    def _graph_succ(self, addr):
        return [s for s in self.succ[addr] if s is not None] + \
            self.pseudo_succ[addr]

    def _check_reachable(self):
        seen = set()
        stack = [self.entry]
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            stack.extend(self._graph_succ(node))
        for b in self.blocks:
            if b.addr not in seen:
                _fail("unreachable_block:%s" % (b.addr,))

    def _dominators(self):
        # Iterative bitmask dominators over the pseudo graph.
        addrs = [b.addr for b in self.blocks]
        bit = {a: 1 << i for i, a in enumerate(addrs)}
        all_bits = (1 << len(addrs)) - 1
        dom = {a: all_bits for a in addrs}
        dom[self.entry] = bit[self.entry]
        preds = {a: [] for a in addrs}
        for a in addrs:
            for s in self._graph_succ(a):
                preds[s].append(a)
        # Reverse postorder for faster convergence.
        order = []
        seen = set()
        stack = [(self.entry, False)]
        while stack:
            node, done = stack.pop()
            if done:
                order.append(node)
                continue
            if node in seen:
                continue
            seen.add(node)
            stack.append((node, True))
            for s in self._graph_succ(node):
                stack.append((s, False))
        rpo = list(reversed(order))
        changed = True
        while changed:
            changed = False
            for node in rpo:
                if node == self.entry:
                    continue
                ps = [p for p in preds[node] if p in seen]
                if not ps:
                    continue
                new = all_bits
                for p in ps:
                    new &= dom[p]
                new |= bit[node]
                if new != dom[node]:
                    dom[node] = new
                    changed = True
        self._dom_bit = bit
        return dom

    def _dominates(self, dominator, node):
        return bool(self.dom[node] & self._dom_bit[dominator])

    def _find_back_edges(self):
        back = {}
        for b in self.blocks:
            for s in self.succ[b.addr]:
                if s is not None and self._dominates(s, b.addr):
                    back.setdefault(s, []).append(b.addr)
        return back

    def _natural_loop(self, header):
        loop = {header}
        stack = [src for src in self.back_edges.get(header, [])
                 if src != header]
        while stack:
            node = stack.pop()
            if node in loop:
                continue
            loop.add(node)
            stack.extend(self.preds[node])
        return loop

    def _reachable(self, start):
        if start is None:
            return set()
        cached = self._reach_cache.get(start)
        if cached is not None:
            return cached
        seen = set()
        stack = [start]
        while stack:
            node = stack.pop()
            if node is None or node in seen:
                continue
            seen.add(node)
            stack.extend(s for s in self.succ[node] if s is not None)
        self._reach_cache[start] = seen
        return seen

    def _bfs_dist(self, start):
        dist = {}
        if start is None:
            return dist
        queue = deque([start])
        dist[start] = 0
        while queue:
            node = queue.popleft()
            for s in self.succ[node]:
                if s is not None and s not in dist:
                    dist[s] = dist[node] + 1
                    queue.append(s)
        return dist

    def _find_merge(self, taken, fall, cond_addr):
        dist_t = self._bfs_dist(taken)
        dist_f = self._bfs_dist(fall)
        common = (set(dist_t) & set(dist_f)) - {cond_addr}
        if not common:
            return None
        return min(
            common,
            key=lambda a: (dist_t[a] + dist_f[a],
                           max(dist_t[a], dist_f[a]),
                           self.by_addr[a].index))

    def _scan_clauses(self, try_addr):
        """Clause blocks owned by the try at ``try_addr`` (layout scan).

        Depth tracking keeps nested-try clauses (which require their own
        ``# end try:``) from being claimed by the outer try.
        """
        start = self.by_addr[try_addr].index
        depth = 1
        clauses = []
        end_try = None
        for block in self.blocks[start + 1:]:
            stop = False
            for stmt in block.stmts:
                kind = _marker_kind(stmt)
                if kind == "try":
                    depth += 1
                elif kind in ("except", "finally"):
                    if depth == 1 and block.addr not in clauses:
                        clauses.append(block.addr)
                elif kind == "end_try":
                    depth -= 1
                    if depth == 0:
                        end_try = block.addr
                        stop = True
                        break
            if stop:
                break
        return clauses, end_try

    # -- state snapshot (tentative structuring) ---------------------------

    def _snapshot(self):
        return (set(self.visited), dict(self.constructs),
                len(self.emitted_stmts))

    def _restore(self, snap):
        self.visited = set(snap[0])
        self.constructs = dict(snap[1])
        del self.emitted_stmts[snap[2]:]

    # -- main entry --------------------------------------------------------

    def run(self):
        result = self._emit_seq(self.entry, frozenset(), ())
        missing = [b.addr for b in self.blocks if b.addr not in self.visited]
        if missing:
            _fail("unvisited_block:%s" % (missing[0],))
        lines = result.lines if result.lines else ["pass"]
        return lines

    # -- sequence structuring ----------------------------------------------

    def _emit_seq(self, start, stops, loops, tail=False, override=None,
                  start_previsited=False, allow_start_header=False):
        self.depth += 1
        if self.depth > _MAX_DEPTH:
            self.depth -= 1
            _fail("nesting_too_deep")
        try:
            return self._emit_seq_inner(start, stops, loops, tail, override,
                                        start_previsited, allow_start_header)
        finally:
            self.depth -= 1

    def _emit_seq_inner(self, start, stops, loops, tail, override,
                        start_previsited, allow_start_header):
        lines = []
        cur = start
        first = True
        cur_override = override
        while True:
            self.steps += 1
            if self.steps > _MAX_STEPS:
                _fail("step_limit_exceeded")
            if cur is None:
                return _Result(lines, "exit")
            if loops and cur == loops[-1].header and \
                    not (first and allow_start_header) and \
                    not (first and cur in stops):
                if not tail:
                    lines.append("continue")
                    self.constructs["continue"] += 1
                return _Result(lines, "exit")
            if loops and loops[-1].exit is not None and \
                    cur == loops[-1].exit and \
                    not (first and cur in stops):
                lines.append("break")
                self.constructs["break"] += 1
                return _Result(lines, "exit")
            if cur in stops and not (first and start_previsited):
                return _Result(lines, "stop", cur)
            if cur in self.visited and not (first and start_previsited):
                _fail("block_revisited:%s" % (cur,))
            block = self.by_addr[cur]
            stmts = cur_override if (first and cur_override is not None) \
                else block.stmts
            cur_override = None
            if not (first and start_previsited):
                self.visited.add(cur)
            is_first = first
            first = False

            action = self._process_block(
                block, stmts, lines, stops, loops, tail, is_first)
            if isinstance(action, _Result):
                action.lines = lines + action.lines
                return action
            cur = action  # next addr or None

    def _emit_stmts(self, lines, stmts):
        for stmt in stmts:
            if _marker_kind(stmt) == "end_try":
                continue
            lines.append(stmt)
            self.emitted_stmts.append(stmt)

    def _process_block(self, block, stmts, lines, stops, loops, tail,
                       is_first):
        """Process one block; return next addr/None or a _Result."""
        addr = block.addr
        markers = [_marker_kind(s) for s in stmts]

        # Loop header?  (Checked before try: a try block that is also a
        # jump/fallthrough loop header is structured inside the loop.)
        in_loop_stack = any(lp.header == addr for lp in loops)
        if not in_loop_stack and self.back_edges.get(addr):
            return self._process_loop_header(
                block, stmts, lines, stops, loops, tail)

        if "try" in markers:
            return self._process_try(block, stmts, lines, stops, loops)
        if "except" in markers or "finally" in markers:
            _fail("orphan_except_block:%s" % (addr,))
        if any(_FOR_MARKER_RE.match(s.strip()) for s in stmts):
            _fail("for_marker_without_loop:%s" % (addr,))

        if block.kind == "cond":
            return self._process_cond(block, stmts, lines, stops, loops,
                                      tail)
        # jump / fallthrough / return
        self._emit_stmts(lines, stmts)
        if block.kind == "return":
            if not any(s.strip().startswith("return") for s in stmts):
                lines.append("return")
            return _Result([], "exit")
        target = self.succ[addr][0] if self.succ[addr] else None
        return self._jump_action(target, lines, stops, loops, tail)

    def _jump_action(self, target, lines, stops, loops, tail):
        if target is None:
            return _Result([], "exit")
        if loops and target == loops[-1].header:
            if not tail:
                lines.append("continue")
                self.constructs["continue"] += 1
            return _Result([], "exit")
        if loops and loops[-1].exit is not None and target == loops[-1].exit:
            lines.append("break")
            self.constructs["break"] += 1
            return _Result([], "exit")
        for lp in loops[:-1]:
            if target == lp.header or target == lp.exit:
                _fail("cross_loop_jump:%s" % (target,))
        if target in stops:
            return _Result([], "stop", target)
        return target

    # -- loops ---------------------------------------------------------------

    def _loop_exit(self, loop_nodes):
        targets = []
        for node in loop_nodes:
            for s in self.succ[node]:
                if s is not None and s not in loop_nodes \
                        and s not in targets:
                    targets.append(s)
        non_return = [t for t in targets
                      if self.by_addr[t].kind != "return"]
        if len(non_return) > 1:
            _fail("multiple_loop_exits:%s" % (",".join(
                str(t) for t in non_return),))
        if non_return:
            return non_return[0]
        if len(targets) == 1:
            return targets[0]
        return None

    def _for_pattern(self, stmts, cond_expr, lines):
        """Return (for_line, remaining_header_stmts) or None."""
        for i, stmt in enumerate(stmts):
            m = _FOR_MARKER_RE.match(stmt.strip())
            if m:
                rest = stmts[:i] + stmts[i + 1:]
                return ("for %s in %s:" % (m.group(1).strip(),
                                           m.group(2).strip()), rest)
        if cond_expr is None:
            return None
        for i, stmt in enumerate(stmts):
            m = _NEXT_RE.match(stmt.strip())
            if not m:
                continue
            target, it_var, default = m.group(1), m.group(2), m.group(3)
            # Exhaustion condition?
            if default is not None and default.strip() == "None":
                exhausted = "is not None" in cond_expr
            elif default is not None:
                exhausted = default.strip() in cond_expr
            else:
                exhausted = cond_expr in ("True", "1") or \
                    "has_next" in cond_expr or "sentinel" in cond_expr
            if not exhausted:
                return None
            # Earlier `it = iter(expr)` among emitted stmts?
            iterable = None
            for prev in reversed(self.emitted_stmts):
                im = _ITER_RE.match(prev.strip())
                if im and im.group(1) == it_var:
                    iterable = im.group(2).strip()
                    break
                assign = re.match(r"^%s\s*=" % re.escape(it_var),
                                  prev.strip())
                if assign:
                    break
            if iterable is None:
                return None
            # Drop a directly-preceding iter() line; the for replaces it.
            if lines:
                im = _ITER_RE.match(lines[-1].strip())
                if im and im.group(1) == it_var:
                    lines.pop()
            rest = stmts[:i] + stmts[i + 1:]
            return ("for %s in %s:" % (target.strip(), iterable), rest)
        return None

    def _process_loop_header(self, block, stmts, lines, stops, loops, tail):
        addr = block.addr
        loop_nodes = self._natural_loop(addr)
        markers = [_marker_kind(s) for s in stmts]

        if block.kind == "cond":
            if "try" in markers:
                _fail("try_on_loop_header:%s" % (addr,))
            taken, fall = self.succ[addr][0], (
                self.succ[addr][1] if len(self.succ[addr]) > 1 else None)
            # succ was deduped; recompute fall precisely.
            fall = self._fallthrough(block)
            taken_in = taken in loop_nodes
            fall_in = fall is not None and fall in loop_nodes
            if taken_in != fall_in:
                return self._cond_loop(block, stmts, lines, stops, loops,
                                       taken, fall, taken_in)
            # Both successors inside (or outside): while True shape below.

        # while True / for-marker loop: body starts at the header itself,
        # except a for-marker header whose body is its successor.
        exit_addr = self._loop_exit(loop_nodes)
        ctx = _Loop(addr, exit_addr)
        for_pat = self._for_pattern(stmts, None, lines)
        if for_pat is not None and block.kind in ("jump", "fallthrough"):
            for_line, rest = for_pat
            body_start = self.succ[addr][0] if self.succ[addr] else None
            body_lines = list(rest)
            self.emitted_stmts.extend(rest)
            if body_start is not None and body_start != addr and \
                    body_start != exit_addr:
                result = self._emit_seq(
                    body_start, stops | {addr} |
                    ({exit_addr} if exit_addr is not None else set()),
                    loops + (ctx,), tail=True)
                self._check_loop_body_end(result, addr, exit_addr)
                body_lines += result.lines
            self.constructs["for"] += 1
            lines.append(for_line)
            lines.extend(_body(body_lines))
            return exit_addr
        if "except" in markers or "finally" in markers:
            _fail("orphan_except_block:%s" % (addr,))
        # Reprocess the header as the first body block with the loop
        # context active; it is already marked visited by the caller.
        body_stops = stops | ({exit_addr} if exit_addr is not None
                              else set())
        result = self._emit_seq(addr, body_stops, loops + (ctx,),
                                tail=True, override=stmts,
                                start_previsited=True,
                                allow_start_header=True)
        self._check_loop_body_end(result, addr, exit_addr)
        self.constructs["while"] += 1
        lines.append("while True:")
        lines.extend(_body(result.lines))
        return exit_addr

    def _check_loop_body_end(self, result, header, exit_addr):
        if result.end == "stop" and result.end_node not in (header,
                                                            exit_addr):
            _fail("loop_body_cross_jump:%s" % (result.end_node,))

    def _fallthrough(self, block):
        idx = block.index
        return self.blocks[idx + 1].addr if idx + 1 < len(self.blocks) \
            else None

    def _cond_loop(self, block, stmts, lines, stops, loops, taken, fall,
                   taken_in):
        addr = block.addr
        effective = block.cond.strip() if not block.invert \
            else _negate(block.cond)
        if taken_in:
            body_start, exit_addr, cond_expr = taken, fall, effective
        else:
            body_start, exit_addr = fall, taken
            cond_expr = _negate(effective)
        ctx = _Loop(addr, exit_addr)
        for_pat = self._for_pattern(stmts, cond_expr, lines)
        if for_pat is not None:
            header_line, header_stmts = for_pat
            is_for = True
        else:
            header_line, header_stmts = None, list(stmts)
            is_for = False
        body_lines = []
        if body_start is not None and body_start != addr and \
                body_start != exit_addr:
            result = self._emit_seq(
                body_start,
                stops | {addr} |
                ({exit_addr} if exit_addr is not None else set()),
                loops + (ctx,), tail=True)
            self._check_loop_body_end(result, addr, exit_addr)
            body_lines = result.lines
        if is_for:
            self.constructs["for"] += 1
            lines.append(header_line)
            lines.extend(_body(list(header_stmts) + body_lines))
            self.emitted_stmts.extend(header_stmts)
        elif header_stmts:
            # Header statements run every iteration: while True + check.
            self.constructs["while"] += 1
            self.constructs["break"] += 1
            lines.append("while True:")
            inner = list(header_stmts)
            inner.append("if %s:" % _negate(cond_expr))
            inner.append("    break")
            inner.extend(body_lines)
            lines.extend(_indent(inner))
            self.emitted_stmts.extend(header_stmts)
        else:
            self.constructs["while"] += 1
            lines.append("while %s:" % cond_expr)
            lines.extend(_body(body_lines))
        return exit_addr

    # -- conditionals --------------------------------------------------------

    def _escape_kind(self, node, loops):
        if node is None or not loops:
            return None
        if node == loops[-1].header:
            return "continue"
        if loops[-1].exit is not None and node == loops[-1].exit:
            return "break"
        for lp in loops[:-1]:
            if node == lp.header or node == lp.exit:
                _fail("cross_loop_jump:%s" % (node,))
        return None

    def _process_cond(self, block, stmts, lines, stops, loops, tail):
        addr = block.addr
        self._emit_stmts(lines, stmts)
        taken = block.target
        fall = self._fallthrough(block)
        effective = block.cond.strip() if not block.invert \
            else _negate(block.cond)

        if taken == fall:
            return self._jump_action(taken, lines, stops, loops, tail)

        taken_esc = self._escape_kind(taken, loops)
        fall_esc = self._escape_kind(fall, loops)
        if taken_esc and fall_esc:
            if tail and "continue" in (taken_esc, fall_esc):
                # Falling out of the body bottom iterates anyway.
                if taken_esc == "break":
                    lines.append("if %s:" % effective)
                    lines.append("    break")
                    self.constructs["if"] += 1
                    self.constructs["break"] += 1
                else:
                    lines.append("if %s:" % _negate(effective))
                    lines.append("    break")
                    self.constructs["if"] += 1
                    self.constructs["break"] += 1
                return _Result([], "exit")
            lines.append("if %s:" % effective)
            lines.append("    " + taken_esc)
            lines.append("else:")
            lines.append("    " + fall_esc)
            self.constructs["if"] += 1
            self.constructs[taken_esc] += 1
            self.constructs[fall_esc] += 1
            return _Result([], "exit")
        if taken_esc or fall_esc:
            if taken_esc:
                esc, other, esc_cond = taken_esc, fall, effective
            else:
                esc, other, esc_cond = fall_esc, taken, _negate(effective)
            lines.append("if %s:" % esc_cond)
            lines.append("    " + esc)
            self.constructs["if"] += 1
            self.constructs[esc] += 1
            if other is None:
                return _Result([], "exit")
            return other

        # Guard flattening: a branch that cannot reach the continuation
        # (disjoint reachable sets) and leaves the region becomes
        # ``if cond: <branch>`` followed by the continuation flat.  This
        # covers early return / break / continue guards and, when the
        # continuation is itself a conditional, elif chains.
        for branch, branch_cond, continuation in (
                (taken, effective, fall),
                (fall, _negate(effective), taken)):
            if branch is None:
                continue
            if continuation is not None and \
                    self._reachable(branch) & self._reachable(continuation):
                continue
            snap = self._snapshot()
            try:
                result = self._emit_seq(branch, stops, loops, tail=False)
            except _StructureError:
                self._restore(snap)
                continue
            if result.end != "exit":
                self._restore(snap)
                continue
            self.constructs["if"] += 1
            guard_lines = ["if %s:" % branch_cond] + _body(result.lines)
            if continuation is not None:
                chain = self._try_elif_chain(continuation, stops, loops,
                                             tail)
                if chain is not None:
                    lines.extend(guard_lines)
                    lines.extend(chain.lines)
                    return _Result([], chain.end, chain.end_node)
            lines.extend(guard_lines)
            if continuation is None:
                return _Result([], "exit")
            return continuation

        # Generic if / if-else around the nearest common merge.
        merge = self._find_merge(taken, fall, addr)
        if merge is not None and not (
                self._dominates(addr, merge) or merge in stops or
                (loops and merge in (loops[-1].header, loops[-1].exit))):
            _fail("cross_jump_merge:%s" % (merge,))
        branch_stops = stops | ({merge} if merge is not None else set())
        then_result = self._branch(taken, branch_stops, loops)
        else_result = self._branch(fall, branch_stops, loops)
        for result in (then_result, else_result):
            if result.end == "stop" and result.end_node != merge:
                _fail("branch_cross_jump:%s" % (result.end_node,))
        then_lines, else_lines = then_result.lines, else_result.lines
        if then_lines and else_lines:
            self.constructs["if"] += 1
            lines.append("if %s:" % effective)
            lines.extend(_indent(then_lines))
            if _is_single_if(else_lines):
                lines.append("elif " + else_lines[0][3:])
                lines.extend(else_lines[1:])
            else:
                lines.append("else:")
                lines.extend(_indent(else_lines))
        elif then_lines:
            self.constructs["if"] += 1
            lines.append("if %s:" % effective)
            lines.extend(_indent(then_lines))
        elif else_lines:
            self.constructs["if"] += 1
            lines.append("if %s:" % _negate(effective))
            lines.extend(_indent(else_lines))
        if merge is None:
            return _Result([], "exit")
        if merge in stops:
            return _Result([], "stop", merge)
        if loops and merge in (loops[-1].header, loops[-1].exit):
            return _Result([], "exit")
        return merge

    def _try_elif_chain(self, continuation, stops, loops, tail):
        """Build ``elif``/``else`` lines after a guard ``if``.

        Returns a _Result with the chain lines, or None (with no state
        changed) when the continuation is not a chainable conditional:
        a cond block with no leading statements whose one side is a
        guard branch (leaves the region) or a loop escape.  The final
        continuation becomes the ``else`` body.
        """
        lines = []
        cur = continuation
        while cur is not None and cur not in stops:
            block = self.by_addr[cur]
            if block.kind != "cond" or self.back_edges.get(cur) or \
                    any(_marker_kind(s) != "end_try" for s in block.stmts):
                break
            taken = block.target
            fall = self._fallthrough(block)
            if taken == fall:
                break
            effective = block.cond.strip() if not block.invert \
                else _negate(block.cond)
            snap = self._snapshot()
            self.visited.add(cur)
            chained = False
            for branch, branch_cond, cont in (
                    (taken, effective, fall),
                    (fall, _negate(effective), taken)):
                esc = self._escape_kind(branch, loops) \
                    if branch is not None else None
                if esc is not None:
                    self.constructs["if"] += 1
                    self.constructs[esc] += 1
                    lines.append("elif %s:" % branch_cond)
                    lines.append("    " + esc)
                    cur = cont
                    chained = True
                    break
                if branch is None:
                    continue
                if cont is not None and \
                        self._reachable(branch) & self._reachable(cont):
                    continue
                snap_branch = self._snapshot()
                try:
                    result = self._emit_seq(branch, stops, loops,
                                            tail=False)
                except _StructureError:
                    self._restore(snap_branch)
                    continue
                if result.end != "exit":
                    self._restore(snap_branch)
                    continue
                self.constructs["if"] += 1
                lines.append("elif %s:" % branch_cond)
                lines.extend(_body(result.lines))
                cur = cont
                chained = True
                break
            if not chained:
                self._restore(snap)
                break
        if not lines:
            return None
        if cur is None:
            return _Result(lines, "exit")
        if cur in stops:
            return _Result(lines, "stop", cur)
        esc = self._escape_kind(cur, loops)
        if esc is not None:
            if not (tail and esc == "continue"):
                lines.append("else:")
                lines.append("    " + esc)
                self.constructs[esc] += 1
            return _Result(lines, "exit")
        rest = self._emit_seq(cur, stops, loops, tail=tail)
        lines.append("else:")
        lines.extend(_body(rest.lines))
        return _Result(lines, rest.end, rest.end_node)

    def _branch(self, start, stops, loops):
        if start is None:
            return _Result([], "exit")
        return self._emit_seq(start, stops, loops, tail=False)

    # -- try / except ---------------------------------------------------------

    def _process_try(self, block, stmts, lines, stops, loops):
        addr = block.addr
        try_idx = next(i for i, s in enumerate(stmts)
                       if _marker_kind(s) == "try")
        before = stmts[:try_idx]
        after = stmts[try_idx + 1:]
        self._emit_stmts(lines, before)

        # Same-block try ... except/finally.
        clause_idx = next(
            (i for i, s in enumerate(after)
             if _marker_kind(s) in ("except", "finally")), None)
        if clause_idx is not None:
            if block.kind == "cond":
                _fail("try_marker_on_conditional_block:%s" % (addr,))
            try_body = after[:clause_idx]
            clause_stmt = after[clause_idx]
            handler = after[clause_idx + 1:]
            self.constructs["try"] += 1
            lines.append("try:")
            lines.extend(_body(try_body))
            lines.append(self._clause_line(clause_stmt))
            lines.extend(_body(handler))
            self.emitted_stmts.extend(try_body + handler)
            if block.kind == "return":
                return _Result([], "exit")
            target = self.succ[addr][0] if self.succ[addr] else None
            return self._jump_action(target, lines, stops, loops, False)

        clauses, end_try = self._scan_clauses(addr)
        # Determine the merge block.
        merge = end_try
        if merge is None and clauses:
            last = self.by_addr[clauses[-1]]
            if last.kind == "jump":
                merge = last.target
            elif block.kind == "jump" and block.target not in clauses:
                merge = block.target
            elif last.kind == "fallthrough":
                merge = self.succ[last.addr][0] if self.succ[last.addr] \
                    else None
            elif last.kind == "return":
                merge = None
        if merge is not None and self.by_addr[merge].index > block.index:
            clauses = [c for c in clauses
                       if self.by_addr[c].index < self.by_addr[merge].index]
        if not clauses:
            _fail("try_without_except:%s" % (addr,))
        if merge in clauses or merge == addr:
            _fail("try_bad_merge:%s" % (addr,))
        kinds = []
        for c in clauses:
            cblock = self.by_addr[c]
            kind = next(_marker_kind(s) for s in cblock.stmts
                        if _marker_kind(s) in ("except", "finally"))
            kinds.append(kind)
        if kinds.count("finally") > 1 or \
                ("finally" in kinds and kinds[-1] != "finally"):
            _fail("try_bad_clause_order:%s" % (addr,))
        for c in clauses:
            if c in self.visited:
                _fail("block_revisited:%s" % (c,))

        region_stops = stops | set(clauses) | \
            ({merge} if merge is not None else set())

        # Try body.
        if block.kind == "return":
            body_lines = list(after)
            if not any(s.strip().startswith("return") for s in after):
                body_lines.append("return")
            self.emitted_stmts.extend(after)
        elif block.kind == "cond":
            result = self._emit_seq(addr, region_stops, loops, tail=False,
                                    override=after, start_previsited=True)
            self._check_try_region_end(result, clauses, merge)
            body_lines = result.lines
        else:
            body_lines = list(after)
            self.emitted_stmts.extend(after)
            succ = self.succ[addr][0] if self.succ[addr] else None
            if succ is not None and succ != merge and succ not in clauses:
                result = self._emit_seq(succ, region_stops, loops,
                                        tail=False)
                self._check_try_region_end(result, clauses, merge)
                body_lines += result.lines

        self.constructs["try"] += 1
        lines.append("try:")
        lines.extend(_body(body_lines))

        # Clauses.
        for clause_addr in clauses:
            cblock = self.by_addr[clause_addr]
            self.visited.add(clause_addr)
            c_idx = next(i for i, s in enumerate(cblock.stmts)
                         if _marker_kind(s) in ("except", "finally"))
            handler_head = cblock.stmts[:c_idx]
            handler_after = cblock.stmts[c_idx + 1:]
            if handler_head:
                _fail("statements_before_except_marker:%s" % (clause_addr,))
            clause_stmt = cblock.stmts[c_idx]
            if cblock.kind == "return":
                handler_lines = list(handler_after)
                if not any(s.strip().startswith("return")
                           for s in handler_after):
                    handler_lines.append("return")
                self.emitted_stmts.extend(handler_after)
            elif cblock.kind == "cond":
                result = self._emit_seq(clause_addr, region_stops, loops,
                                        tail=False, override=handler_after,
                                        start_previsited=True)
                self._check_try_region_end(result, clauses, merge)
                handler_lines = result.lines
            else:
                handler_lines = list(handler_after)
                self.emitted_stmts.extend(handler_after)
                succ = self.succ[clause_addr][0] \
                    if self.succ[clause_addr] else None
                if succ is not None and succ != merge and \
                        succ not in clauses:
                    result = self._emit_seq(succ, region_stops, loops,
                                            tail=False)
                    self._check_try_region_end(result, clauses, merge)
                    handler_lines += result.lines
            lines.append(self._clause_line(clause_stmt))
            lines.extend(_body(handler_lines))

        if merge is None:
            return _Result([], "exit")
        return merge

    def _check_try_region_end(self, result, clauses, merge):
        if result.end == "stop" and result.end_node != merge and \
                result.end_node not in clauses:
            _fail("try_region_cross_jump:%s" % (result.end_node,))

    @staticmethod
    def _clause_line(stmt):
        s = stmt.strip()
        if _FINALLY_RE.match(s):
            return "finally:"
        m = _EXCEPT_RE.match(s)
        inner = (m.group(1) or "").strip()
        if ":" in inner or ";" in inner:
            _fail("bad_except_marker:%s" % (s,))
        return "except %s:" % inner if inner else "except:"


def _validate(blocks):
    if not isinstance(blocks, list):
        _fail("blocks_not_a_list")
    if len(blocks) > _MAX_BLOCKS:
        _fail("too_many_blocks:%d" % len(blocks))
    normalized = []
    seen_addr = set()
    total_stmts = 0
    for index, raw in enumerate(blocks):
        if not isinstance(raw, dict):
            _fail("block_not_a_dict:%d" % index)
        addr = raw.get("addr")
        if not isinstance(addr, int) or isinstance(addr, bool):
            _fail("bad_block_address:%d" % index)
        if addr in seen_addr:
            _fail("duplicate_block_address:%s" % (addr,))
        seen_addr.add(addr)
        stmts_raw = raw.get("stmts", [])
        if not isinstance(stmts_raw, list) or \
                not all(isinstance(s, str) for s in stmts_raw):
            _fail("bad_statements:%s" % (addr,))
        stmts = []
        for stmt in stmts_raw:
            for line in stmt.splitlines():
                line = line.rstrip()
                if line.strip():
                    stmts.append(line.strip())
        total_stmts += len(stmts)
        if total_stmts > _MAX_STMTS:
            _fail("too_many_statements")
        term = raw.get("terminator")
        if not isinstance(term, dict):
            _fail("bad_terminator:%s" % (addr,))
        kind = term.get("kind")
        if kind not in ("jump", "cond", "return", "fallthrough"):
            _fail("bad_terminator_kind:%s" % (addr,))
        target = term.get("target")
        if target is not None and (not isinstance(target, int)
                                   or isinstance(target, bool)):
            _fail("bad_target:%s" % (addr,))
        cond = term.get("cond")
        invert = term.get("invert", False)
        if not isinstance(invert, bool):
            _fail("bad_invert:%s" % (addr,))
        if kind in ("jump", "cond") and target is None:
            _fail("missing_target:%s" % (addr,))
        if kind == "cond" and (not isinstance(cond, str)
                               or not cond.strip()):
            _fail("missing_condition:%s" % (addr,))
        normalized.append(_Block(addr, stmts, kind, target, cond, invert,
                                 index))
    for b in normalized:
        if b.target is not None and b.target not in seen_addr:
            _fail("unknown_target:%s" % (b.target,))
    return normalized


def structure_blocks_detailed(blocks):
    """Structure ``blocks``; return lines/reason/construct counts.

    ``lines`` is a list of Python source lines (4-space indent per level,
    no indent at the root, ``["pass"]`` for an empty body) or ``None``
    when the CFG cannot be structured safely.  ``reason`` is ``"ok"`` on
    success or a named failure reason.  ``constructs`` counts emitted
    constructs (``if`` includes ``elif`` clauses); on failure the counts
    are partial, up to the point of failure.
    """
    constructs = {"if": 0, "while": 0, "for": 0, "try": 0,
                  "break": 0, "continue": 0}
    try:
        normalized = _validate(blocks)
        if not normalized:
            return {"lines": ["pass"], "reason": "ok",
                    "constructs": constructs}
        structurer = _Structurer(normalized)
        constructs = structurer.constructs
        lines = structurer.run()
    except _StructureError as exc:
        return {"lines": None, "reason": str(exc),
                "constructs": constructs}
    except RecursionError:
        return {"lines": None, "reason": "recursion_limit",
                "constructs": constructs}
    # The result must be valid Python as a function body (this also
    # rejects break/continue outside a loop).
    source = "def _structured():\n" + "\n".join(_indent(lines)) + "\n"
    try:
        compile(source, "<structured>", "exec")
        ast.parse("\n".join(lines))
    except SyntaxError as exc:
        return {"lines": None,
                "reason": "invalid_generated_python:%s" % (exc.msg,),
                "constructs": constructs}
    return {"lines": lines, "reason": "ok", "constructs": constructs}


def structure_blocks(blocks):
    """Return structured Python lines for ``blocks``, or ``None``.

    Thin wrapper around :func:`structure_blocks_detailed`; see the module
    docstring for the input contract and supported constructs.
    """
    return structure_blocks_detailed(blocks)["lines"]


# --------------------------------------------------------------------------
# Structure metric (1.0.0 round): how much of the original source
# *structure* a recovered module reproduces, with an explicit,
# non-narrowed denominator.
#
# Denominator -- every unit below is counted once per occurrence in the
# ORIGINAL source, whether or not recovery is expected to reach it:
#   modules     1 per original module.
#   classes     every ClassDef, keyed by its full qualname path
#               (``Outer.Inner``); a hoisted/renamed class does not match.
#   functions   every def/async def NOT directly inside a class,
#               including nested functions, keyed by qualname path
#               (``traced.decorator.wrapper``); hoisting a nested
#               function to module level does not match its unit.
#   methods     every def/async def directly inside a class, keyed by
#               ``Class.method`` qualname.
#   signatures  1 per function/method above: async flag, parameter
#               names and order, positional-only / keyword-only /
#               *args / **kwargs kinds, default values (normalised
#               AST), annotations, return annotation and decorators
#               must all match exactly.  A signature only counts when
#               its function/method unit matched by qualname.
#   imports     every imported binding (alias) at any scope, keyed by
#               (scope qualname, level, module, imported name, asname).
#   assignments every assignment *target name* at module or class
#               scope (Assign/AnnAssign/AugAssign, tuple/list targets
#               unpacked, ``for``/``with`` targets at those scopes),
#               keyed by (scope qualname, target name).  Local
#               assignments inside function bodies are body recovery,
#               measured by the bodies/behaviour layers, not here.
#   constants   every literal occurrence (str/bytes/int/float/complex/
#               bool/None/Ellipsis, docstrings included) in the
#               original, matched as a multiset of (type, value)
#               against the recovered module.  Literals inside the
#               recovered ``_RECOVERED_CONSTANTS`` metadata tuple do
#               NOT count: a constant dumped there is recovered as
#               data, not placed in the structure.  Negative numbers
#               count as the signed literal on both sides.
#
# Numerator: units matched as above.  Extra recovered items (invented
# or hoisted defs, extra imports/assignments/constants) never raise
# the ratio; they are reported separately under ``extra`` as a
# precision diagnostic.  The headline ratio is total matched / total
# denominator across all categories; per-category ratios are reported
# alongside so a weak category cannot hide inside the total.
# --------------------------------------------------------------------------

STRUCTURE_METRIC_DEFINITION = (
    "modules(1) + classes + functions + methods (qualname-exact, "
    "nested included) + signatures (1 per def: async, params/kinds, "
    "defaults, annotations, decorators) + imports (per binding, "
    "scope-exact) + module/class assignment targets + literal "
    "constant occurrences (multiset, _RECOVERED_CONSTANTS excluded); "
    "ratio = matched / denominator, extras reported separately"
)

_METRIC_CATEGORIES = ("modules", "classes", "functions", "methods",
                      "signatures", "imports", "assignments",
                      "constants")


def _metric_signature(node):
    args = node.args

    def dump(expr):
        return ast.dump(expr) if expr is not None else None

    def params(items):
        return tuple((a.arg, dump(a.annotation)) for a in items)

    defaults = tuple(dump(d) for d in args.defaults)
    kw_defaults = tuple(dump(d) for d in args.kw_defaults)
    return (
        isinstance(node, ast.AsyncFunctionDef),
        params(args.posonlyargs),
        params(args.args),
        defaults,
        (args.vararg.arg, dump(args.vararg.annotation))
        if args.vararg else None,
        params(args.kwonlyargs),
        kw_defaults,
        (args.kwarg.arg, dump(args.kwarg.annotation))
        if args.kwarg else None,
        dump(node.returns),
        tuple(dump(d) for d in node.decorator_list),
    )


def _metric_collect(tree):
    """Structural units of one parsed module, by category."""
    units = {cat: [] for cat in _METRIC_CATEGORIES}
    units["modules"] = ["<module>"]
    signatures = {}

    def target_names(target):
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            names = []
            for elt in target.elts:
                names.extend(target_names(elt))
            return names
        if isinstance(target, ast.Starred):
            return target_names(target.value)
        return []

    def visit(node, scope, in_class):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                qual = scope + child.name
                units["classes"].append(qual)
                visit(child, qual + ".", True)
            elif isinstance(child, (ast.FunctionDef,
                                    ast.AsyncFunctionDef)):
                qual = scope + child.name
                units["methods" if in_class else "functions"].append(qual)
                signatures[qual] = _metric_signature(child)
                visit(child, qual + ".", False)
            elif isinstance(child, ast.Import):
                for alias in child.names:
                    units["imports"].append(
                        (scope.rstrip("."), 0, alias.name, None,
                         alias.asname))
            elif isinstance(child, ast.ImportFrom):
                for alias in child.names:
                    units["imports"].append(
                        (scope.rstrip("."), child.level or 0,
                         child.module, alias.name, alias.asname))
            else:
                # Module/class-scope assignment targets are structure;
                # function-local ones belong to the body layer.
                structural_scope = in_class or scope == ""
                if structural_scope:
                    targets = []
                    if isinstance(child, ast.Assign):
                        for t in child.targets:
                            targets.extend(target_names(t))
                    elif isinstance(child, (ast.AnnAssign,
                                            ast.AugAssign)):
                        targets.extend(target_names(child.target))
                    elif isinstance(child, (ast.For, ast.AsyncFor)):
                        targets.extend(target_names(child.target))
                    elif isinstance(child, (ast.With, ast.AsyncWith)):
                        for item in child.items:
                            if item.optional_vars is not None:
                                targets.extend(
                                    target_names(item.optional_vars))
                    for name in targets:
                        units["assignments"].append(
                            (scope.rstrip("."), name))
                visit(child, scope, in_class)

    visit(tree, "", False)
    units["signatures"] = list(signatures)
    return units, signatures


def _metric_constants(tree, exclude_recovered_metadata=False):
    """Literal occurrences as a multiset list of (type_name, value)."""
    skip_ids = set()
    if exclude_recovered_metadata:
        for node in tree.body:
            targets = []
            if isinstance(node, ast.Assign):
                targets = [t.id for t in node.targets
                           if isinstance(t, ast.Name)]
            if any(t.startswith("_RECOVERED_CONSTANTS")
                   for t in targets):
                for sub in ast.walk(node):
                    skip_ids.add(id(sub))
    # Fold unary +/- on numeric literals so -1 counts as one signed
    # constant on both sides instead of (1,) plus an operator.
    folded_ids = set()
    values = []
    for node in ast.walk(tree):
        if id(node) in skip_ids or id(node) in folded_ids:
            continue
        if isinstance(node, ast.UnaryOp) and isinstance(
                node.op, (ast.USub, ast.UAdd)) and isinstance(
                node.operand, ast.Constant) and isinstance(
                node.operand.value, (int, float, complex)) and not \
                isinstance(node.operand.value, bool):
            folded_ids.add(id(node.operand))
            value = node.operand.value
            if isinstance(node.op, ast.USub):
                value = -value
            values.append((type(value).__name__, value))
        elif isinstance(node, ast.Constant) and isinstance(
                node.value, (str, bytes, int, float, complex, bool,
                             type(None))) or (
                isinstance(node, ast.Constant)
                and node.value is Ellipsis):
            values.append((type(node.value).__name__, node.value))
    return values


def structure_metric(original_source, recovered_source):
    """Measure recovered structure against the original source.

    Both arguments are Python source text.  Returns a dict with
    per-category ``{"matched", "total", "ratio", "missing"}``, the
    headline ``matched``/``total``/``ratio``, ``extra`` recovered
    units per category (precision diagnostic, never counted in the
    numerator) and the ``definition`` string.  An unparseable side
    scores 0 matched with the parse failure named; the denominator
    still comes from the original whenever it parses.
    """
    result = {"definition": STRUCTURE_METRIC_DEFINITION,
              "categories": {}, "extra": {}}
    try:
        original_tree = ast.parse(original_source)
    except SyntaxError as exc:
        result.update({"matched": 0, "total": 0, "ratio": 0.0,
                       "error": f"original does not parse: {exc}"})
        return result
    orig_units, orig_sigs = _metric_collect(original_tree)
    orig_consts = _metric_constants(original_tree)
    try:
        recovered_tree = ast.parse(recovered_source)
    except SyntaxError as exc:
        recovered_tree = None
        result["error"] = f"recovered does not parse: {exc}"
    if recovered_tree is not None:
        rec_units, rec_sigs = _metric_collect(recovered_tree)
        rec_consts = _metric_constants(
            recovered_tree, exclude_recovered_metadata=True)
    else:
        rec_units = {cat: [] for cat in _METRIC_CATEGORIES}
        rec_sigs = {}
        rec_consts = []

    total_matched = 0
    total_units = 0
    for cat in _METRIC_CATEGORIES:
        if cat == "constants":
            orig_list, rec_list = orig_consts, rec_consts
        elif cat == "signatures":
            orig_list = list(orig_sigs)
            rec_list = [q for q in orig_sigs
                        if rec_sigs.get(q) == orig_sigs[q]]
            # Extra signatures: recovered defs with no original unit.
            result["extra"][cat] = sorted(
                q for q in rec_sigs if q not in orig_sigs)
        else:
            orig_list, rec_list = orig_units[cat], rec_units[cat]
        # Multiset matching: duplicates in the original need the same
        # number of occurrences in the recovered module.
        remaining = list(rec_list)
        matched = 0
        missing = []
        for unit in orig_list:
            if unit in remaining:
                remaining.remove(unit)
                matched += 1
            else:
                missing.append(unit)
        if cat != "signatures":
            result["extra"][cat] = [str(u) for u in remaining]
        total = len(orig_list)
        result["categories"][cat] = {
            "matched": matched,
            "total": total,
            "ratio": round(matched / total, 4) if total else 1.0,
            "missing": [str(u) for u in missing],
        }
        total_matched += matched
        total_units += total
    result["matched"] = total_matched
    result["total"] = total_units
    result["ratio"] = round(total_matched / total_units, 4) \
        if total_units else 0.0
    return result
