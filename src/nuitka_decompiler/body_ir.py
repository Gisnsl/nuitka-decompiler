"""Architecture-neutral body-recovery IR and machine profiles.

Body recovery used to be x86-64 only: the symbolic executor in
:mod:`nuitka_decompiler.bodies` consumed x86-64 instructions directly
(SysV argument registers, ``rax`` return, ``rbp``/``rsp`` frame,
64-bit CPython object layout).  This module is the seam that lets
aarch64, arm32 and x86-32 share that executor -- and therefore its
helper classification, call semantics (``assign`` / ``call`` /
``binop`` / ``compare`` / ``attr`` / ``subscript`` / ``const_load`` /
``branch`` / ``raise`` are produced there, from classified calls) and
its Python printer -- instead of forking 6000 lines per architecture.

A *backend* (``body_aarch64``, ``body_arm32``, ``body_x86_32``)
decodes one architecture into :class:`IRInsn` records in a normalised
vocabulary (``mov``/``lea``/``add``/``cmp``/``call``/``jmp``/``jcc``/
``ret``/``push``/``pop`` ...) over *virtual* registers:

- argument registers are renamed to the executor's canonical names
  in argument order (aarch64 ``x0..x7`` -> ``rdi,rsi,rdx,rcx,r8,r9,
  r10,r11``; arm32 ``r0..r3`` -> ``rdi,rsi,rdx,rcx``; x86-32 has no
  argument registers, cdecl stack slots are used as-is);
- the stack/frame pointers are ``rsp``/``rbp`` on every architecture
  (aarch64 ``sp``/``x29``, arm32 ``sp``/``r11``, x86-32 ``esp``/``ebp``
  via the existing register canonicalisation);
- memory operands carry ``base``/``index``/``scale``/``disp`` plus
  ``rip_target`` when the backend has *proven* the absolute address
  (``adrp``+``add``/``ldr``, ARM literal-pool + ``add pc``, x86-32
  PIC ``ebx`` GOT base, absolute x86-32 operands).  ``rip_target``
  is how module constants, GOT slots and C strings are found, on
  every architecture, exactly as RIP-relative operands do on x86-64;
- 32-bit backends scale displacements and index scales by two, so
  the 32-bit CPython layout (type pointer at +4, tuple items at
  +12, list size/ob_item/allocated at +8/+12/+16, ``python_pars``
  slots 4 bytes apart) presents to the executor as the 64-bit
  layout it already understands (+8/+24/+16/+24/+32, 8-byte slots).
  Fields whose 32-bit offset is not half the 64-bit one simply do
  not match a fingerprint and stay named unknowns -- nothing is
  guessed.  Absolute addresses (``rip_target``) are never scaled.

Anything a backend cannot decode becomes an ``unknown`` IR
instruction (counted, named in the body unknowns, and it invalidates
its destination register); it is never silently dropped or guessed.

The :class:`ArchProfile` carries the remaining per-architecture
facts the executor needs: argument/return registers, caller- and
callee-saved sets, pointer size (module-constant slot stride),
entry state for an ``impl_*`` function (``tstate``, ``function``,
``python_pars``), and the backend decode callable.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "IRInsn",
    "ArchProfile",
    "canonical_body_arch",
    "profile_for_arch",
    "reg",
    "imm",
    "mem",
    "ir_kind",
    "SUPPORTED_ARCHES",
]

SUPPORTED_ARCHES = ("x86_64", "aarch64", "arm32", "x86")

_CANONICAL = {
    "x86_64": "x86_64", "amd64": "x86_64", "x64": "x86_64",
    "aarch64": "aarch64", "arm64": "aarch64", "arm64ec": "aarch64",
    "arm64x": "aarch64",
    "arm32": "arm32", "arm": "arm32", "armv7": "arm32",
    "thumb": "arm32", "armhf": "arm32",
    "x86": "x86", "i386": "x86", "i486": "x86", "i586": "x86",
    "i686": "x86", "x86_32": "x86", "win32": "x86",
}


def canonical_body_arch(arch) -> str | None:
    """Canonical body-recovery arch name, or None if unsupported."""
    if not arch:
        return None
    return _CANONICAL.get(str(arch).strip().lower())


@dataclass
class IRInsn:
    """One normalised instruction.

    ``mnemonic`` is the executor vocabulary; ``arch_mnemonic`` keeps
    the source architecture's name for evidence.  Expansions of one
    machine instruction (``stp``, ``push {..}``, ``cbz``) share the
    machine address; all but the last carry ``size == 0`` so block
    fallthrough arithmetic (``addr + size``) stays exact.
    """

    addr: int
    size: int
    mnemonic: str
    operands: list = field(default_factory=list)
    unknown: bool = False
    raw: bytes = b""
    arch_mnemonic: str = ""

    @property
    def end(self) -> int:
        return self.addr + self.size

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        ops = ", ".join(
            str(o.get("name", o.get("value", "?")))
            if isinstance(o, dict) else str(o) for o in self.operands)
        return "%#x: %s %s" % (self.addr, self.mnemonic, ops)


def reg(name: str, size: int = 64) -> dict:
    return {"kind": "reg", "name": name, "size": size}


def imm(value: int) -> dict:
    return {"kind": "imm", "value": int(value)}


def mem(base=None, disp: int = 0, index=None, scale: int = 1,
        size: int = 64, rip_target=None) -> dict:
    return {"kind": "mem", "base": base, "index": index,
            "scale": scale, "disp": int(disp), "size": size,
            "rip_target": rip_target}


# IR statement/expression kinds.  The executor turns classified
# calls into the semantic kinds (attr/subscript/raise/...); at the
# instruction level these are the kinds a backend can prove alone.
_KIND_BY_MNEMONIC = {
    "mov": "assign", "movzx": "assign", "movsx": "assign",
    "movsxd": "assign", "lea": "const_load", "push": "assign",
    "pop": "assign", "xchg": "assign",
    "call": "call", "ret": "return",
    "add": "binop", "sub": "binop", "xor": "binop", "and": "binop",
    "or": "binop", "imul": "binop", "shl": "binop", "shr": "binop",
    "sar": "binop", "inc": "binop", "dec": "binop", "neg": "binop",
    "not": "binop",
    "cmp": "compare", "test": "compare",
    "jmp": "branch",
}


def ir_kind(insn: IRInsn) -> str:
    """Semantic IR kind of one normalised instruction."""
    mn = insn.mnemonic
    if mn in _KIND_BY_MNEMONIC:
        return _KIND_BY_MNEMONIC[mn]
    if mn.startswith("j") or mn.startswith("cmov") \
            or mn.startswith("set"):
        return "branch"
    if insn.unknown:
        return "unknown"
    return "assign"


@dataclass(frozen=True)
class ArchProfile:
    """Per-architecture facts for the shared symbolic executor."""

    arch: str                 # canonical: x86_64/aarch64/arm32/x86
    bits: int
    ptr_size: int             # module-constant slot stride in bytes
    arg_regs: tuple           # virtual names, in argument order
    ret_reg: str              # virtual return-value register
    caller_saved: frozenset
    callee_saved: frozenset
    # impl(tstate, function, python_pars) entry state.  Register
    # arches seed entry_regs; x86-32 seeds entry_slots (virtual
    # stack-slot keys: [ebp+8]/[ebp+12]/[ebp+16] scaled by two) and
    # pars_slot_key so locals detection can follow the pars pointer
    # loaded from its stack slot.
    entry_regs: tuple = ()    # ((reg, tag), ...) tag in tstate/function/pars
    entry_slots: tuple = ()   # ((slot_key, tag), ...)
    pars_reg: str | None = None
    pars_slot_key: int | None = None
    thumb: bool = False       # arm32: decode as Thumb (set per function)

    def decode(self, data: bytes, addr: int, max_insns: int = 20000):
        """Decode ``data`` at ``addr`` into IR instructions."""
        if self.arch == "x86_64":
            from .x86decode import decode as _decode
            return _decode(data, addr, max_insns=max_insns)
        if self.arch == "aarch64":
            from .body_aarch64 import decode_aarch64_ir
            return decode_aarch64_ir(data, addr, max_insns=max_insns)
        if self.arch == "arm32":
            from .body_arm32 import decode_arm32_ir
            return decode_arm32_ir(data, addr, thumb=self.thumb,
                                   max_insns=max_insns)
        if self.arch == "x86":
            from .body_x86_32 import decode_x86_32_ir
            return decode_x86_32_ir(data, addr, max_insns=max_insns)
        raise ValueError("unsupported arch %r" % (self.arch,))

    def with_thumb(self, thumb: bool) -> "ArchProfile":
        if thumb == self.thumb:
            return self
        return ArchProfile(
            arch=self.arch, bits=self.bits, ptr_size=self.ptr_size,
            arg_regs=self.arg_regs, ret_reg=self.ret_reg,
            caller_saved=self.caller_saved,
            callee_saved=self.callee_saved,
            entry_regs=self.entry_regs, entry_slots=self.entry_slots,
            pars_reg=self.pars_reg, pars_slot_key=self.pars_slot_key,
            thumb=thumb)


# Virtual argument registers shared by the register architectures:
# the executor's canonical SysV names, extended with r10/r11 for
# AAPCS64's 7th/8th argument (x6/x7).  x86-64 keeps exactly the
# original six, so its call-operand gathering is unchanged.
_ARG_REGS_8 = ("rdi", "rsi", "rdx", "rcx", "r8", "r9", "r10", "r11")

_PROFILES = {
    "x86_64": ArchProfile(
        arch="x86_64", bits=64, ptr_size=8,
        arg_regs=_ARG_REGS_8[:6], ret_reg="rax",
        caller_saved=frozenset(
            {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
             "r10", "r11"}),
        callee_saved=frozenset(
            {"rbx", "rbp", "r12", "r13", "r14", "r15"}),
        entry_regs=(("rdi", "tstate"), ("rsi", "function"),
                    ("rdx", "pars")),
        pars_reg="rdx",
    ),
    # AAPCS64: x0..x7 arguments (renamed rdi..r11), x0 return,
    # x19..x28 callee-saved (x29=rbp frame, x30=lr link register),
    # x9..x18 caller-saved scratch (kept under their own names).
    "aarch64": ArchProfile(
        arch="aarch64", bits=64, ptr_size=8,
        arg_regs=_ARG_REGS_8, ret_reg="rdi",
        caller_saved=frozenset(
            set(_ARG_REGS_8) | {"x8", "x9", "x10", "x11", "x12",
                                "x13", "x14", "x15", "x16", "x17",
                                "x18", "lr"}),
        callee_saved=frozenset(
            {"rbp"} | {"x%d" % i for i in range(19, 29)}),
        entry_regs=(("rdi", "tstate"), ("rsi", "function"),
                    ("rdx", "pars")),
        pars_reg="rdx",
    ),
    # AAPCS32: r0..r3 arguments (renamed rdi..rcx), r0 return,
    # r4..r10 callee-saved (r11=rbp frame), r12/ip + lr caller-saved.
    # Further arguments are stack slots, as on x86-64.
    "arm32": ArchProfile(
        arch="arm32", bits=32, ptr_size=4,
        arg_regs=_ARG_REGS_8[:4], ret_reg="rdi",
        caller_saved=frozenset(
            set(_ARG_REGS_8[:4]) | {"r12", "lr"}),
        callee_saved=frozenset(
            {"rbp"} | {"r%d" % i for i in range(4, 11)}),
        entry_regs=(("rdi", "tstate"), ("rsi", "function"),
                    ("rdx", "pars")),
        pars_reg="rdx",
    ),
    # cdecl: every argument is a stack slot ([esp]/[esp+4]/...,
    # presented scaled as 8-byte virtual slots), eax (rax) return,
    # ebx/esi/edi/ebp callee-saved.
    "x86": ArchProfile(
        arch="x86", bits=32, ptr_size=4,
        arg_regs=(), ret_reg="rax",
        caller_saved=frozenset({"rax", "rcx", "rdx"}),
        callee_saved=frozenset({"rbx", "rbp", "rsi", "rdi"}),
        entry_slots=((8, "tstate"), (16, "function"), (24, "pars")),
        pars_slot_key=24,
    ),
}


def profile_for_arch(arch) -> ArchProfile | None:
    """Profile for an arch spelling, or None when unsupported."""
    canon = canonical_body_arch(arch)
    return _PROFILES.get(canon) if canon else None
