"""x86-32 backend: machine code -> body-recovery IR.

Wraps the existing 32-bit decoder (:mod:`x86decode` with
``bits=32``) and normalises to the virtual machine of
:mod:`nuitka_decompiler.body_ir`:

- cdecl: arguments are stack slots (``[esp]``, ``[esp+4]``, ...),
  ``eax`` is the return register.  Register names already
  canonicalise (``eax``->``rax``, ``esp``->``rsp``, ``ebp``->``rbp``)
  in the shared executor.
- Displacements and index scales are doubled so the 32-bit CPython
  layout presents as the 64-bit layout (type pointer +4 -> +8,
  tuple items +12 -> +24, ``python_pars`` 4-byte slots -> 8-byte
  virtual slots, stack argument slots likewise).  Stack-pointer
  adjustments (``add/sub esp, imm``) double too.  Absolute operands
  (``rip_target`` from the decoder) are never scaled.
- PIC GOT-base tracking: the ``call next; pop ebx; add ebx, imm``
  and ``call __x86.get_pc_thunk; add ebx, imm`` idioms prove the
  GOT base in ``ebx``; following ``[ebx+disp]`` loads/stores and
  ``lea reg, [ebx+disp]`` become proven ``rip_target`` operands --
  how module constants, GOT imports and C strings resolve.  The
  thunk call itself is plumbing and is dropped (it only returns
  the PC in ``ebx``); every other call is kept.  Tracking is
  invalidated at branch targets and when ``ebx`` is rewritten.

Anything else passes through unchanged; undecodable bytes stay
``unknown``.  Pure stdlib; bounded sweep.
"""

from __future__ import annotations

from .body_ir import IRInsn, imm, mem, reg
from .x86decode import decode as _x86_decode

__all__ = ["decode_x86_32_ir"]

_MAX_INSNS = 200_000
_CANON = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
          "esi": "rsi", "edi": "rdi", "esp": "rsp", "ebp": "rbp"}


def _canon_op(op):
    op = dict(op)
    if op.get("kind") == "reg" and op.get("name") in _CANON:
        op["name"] = _CANON[op["name"]]
    for key in ("base", "index"):
        if op.get(key) in _CANON:
            op[key] = _CANON[op[key]]
    return op


def _scale_mem(op: dict, got_base):
    """Double a memory displacement/scale; resolve GOT-relative."""
    base = op.get("base")
    disp = op.get("disp", 0)
    if op.get("rip_target") is not None:
        return op
    if base == "ebx" and got_base is not None and not op.get("index"):
        return mem(None, 0, size=op.get("size", 32),
                   rip_target=got_base + disp)
    if base is None:
        # Absolute/indexed absolute addressing: disp is an address,
        # not a layout offset; do not scale it.
        return op
    out = dict(op)
    out["disp"] = disp * 2
    if op.get("index"):
        out["scale"] = op.get("scale", 1) * 2
    return out


def decode_x86_32_ir(data: bytes, addr: int = 0,
                     max_insns: int = _MAX_INSNS) -> list:
    """Decode x86-32 ``data`` at ``addr`` into body IR."""
    raw = _x86_decode(bytes(data), int(addr), max_insns=max_insns,
                      bits=32)
    branch_targets = set()
    for ins in raw:
        if ins.mnemonic.startswith("j"):
            for op in ins.operands:
                if op["kind"] == "imm":
                    branch_targets.add(op["value"])
    out: list[IRInsn] = []
    got_base = None
    # Pending PIC idiom state: address of the instruction after a
    # call that may be the get_pc_thunk / call-next.
    thunk_next = None
    pop_reg = None
    for i, ins in enumerate(raw):
        if ins.addr in branch_targets and i:
            # ebx is callee-saved: the proven PIC GOT base survives
            # merges and calls; only an ebx rewrite invalidates it.
            thunk_next = None
            pop_reg = None
        mn = ins.mnemonic
        ops = ins.operands
        # call next; pop ebx; add ebx, imm
        if mn == "call" and ops and ops[0]["kind"] == "imm" \
                and ops[0]["value"] == ins.addr + ins.size:
            thunk_next = ins.addr + ins.size
            pop_reg = None
            continue  # plumbing: pushes the PC, popped next
        if thunk_next is not None and mn == "pop" and ops \
                and ops[0]["kind"] == "reg":
            pop_reg = ops[0]["name"]
            # The dropped call-next pushed the PC and this pop
            # removes it: net stack effect is zero, so both become
            # plumbing (the following add proves the GOT base).
            out.append(IRInsn(ins.addr, ins.size, "nop", [],
                              False, ins.raw, "pic-pop-pc"))
            continue
        if mn == "call" and ops and ops[0]["kind"] == "imm":
            # Possible get_pc_thunk: only proven by the following
            # add ebx, imm; keep the call for now and rewrite below
            # if the idiom completes (the executor would otherwise
            # classify the thunk as an unknown helper call and
            # clobber caller-saved registers mid-prologue).
            thunk_next = ins.addr + ins.size
            pop_reg = "ebx"
            out.append(IRInsn(ins.addr, ins.size, mn, list(ops),
                              ins.unknown, ins.raw, mn))
            continue
        if thunk_next is not None and mn == "add" and len(ops) == 2 \
                and ops[0].get("name") == "ebx" \
                and ops[1]["kind"] == "imm" \
                and pop_reg == "ebx":
            got_base = thunk_next + ops[1]["value"]
            # Drop the thunk call emitted just before (if any): it
            # is plumbing whose only effect is ebx = PC.
            if out and out[-1].mnemonic == "call" \
                    and out[-1].addr + out[-1].size == thunk_next:
                out.pop()
            out.append(IRInsn(ins.addr, ins.size, "lea",
                              [reg("rbx", 32),
                               mem(None, 0, rip_target=got_base)],
                              False, ins.raw, "pic-got-base"))
            thunk_next = None
            pop_reg = None
            continue
        thunk_next = None
        pop_reg = None
        # ebx rewritten: GOT base no longer proven.
        if ops and ops[0].get("name") in ("ebx", "bx", "bl") \
                and mn not in ("cmp", "test", "push"):
            got_base = None
        new_ops = []
        for op in ops:
            if op["kind"] == "mem":
                new_ops.append(_canon_op(_scale_mem(op, got_base)))
            else:
                new_ops.append(_canon_op(op))
        if mn in ("add", "sub") and len(new_ops) == 2 \
                and new_ops[0].get("name") == "rsp" \
                and new_ops[1]["kind"] == "imm":
            new_ops = [new_ops[0], imm(new_ops[1]["value"] * 2)]
        out.append(IRInsn(ins.addr, ins.size, mn, new_ops,
                          ins.unknown, ins.raw, mn))
    return out
