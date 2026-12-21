"""Partial x86-64 / x86-32 instruction decoder (pure stdlib).

``bits=64`` (default) is the original long-mode decoder.  ``bits=32``
decodes legacy protected-mode code: no REX (0x40-0x4F are inc/dec),
32-bit addressing (ModRM disp32 is an absolute address, there is no
RIP-relative form), 32-bit push/pop/call operands.  In 32-bit mode a
memory operand with no base/index carries its absolute target in
``rip_target`` so callers can resolve ``call *IAT`` / string
references the same way they resolve RIP-relative ones.

Decodes the instruction subset that compiled-module code actually uses:
prefixes/REX, ``mov``/``lea`` (RIP-relative, reg/reg, immediate, stack
slots), ``call`` rel32/indirect, ``jmp``/``jcc`` rel, ``cmp``/``test``,
ALU ops on registers and memory, ``push``/``pop``, ``ret``, ``nop``,
``endbr64``, ``movzx``/``movsx``, loads/stores ``[reg+disp]``, shifts,
``imul``, common SSE moves (length-correct, operands coarse), and
VEX/EVEX prefixes (length-correct, mnemonic ``vex``/``evex``).

Every instruction is an :class:`Insn` with ``addr``, ``size``,
``mnemonic`` and structured ``operands``:

- register: ``{"kind": "reg", "name": "rax", "size": 64}``
- immediate: ``{"kind": "imm", "value": int}`` (branch targets are
  absolute addresses)
- memory: ``{"kind": "mem", "base": name|None, "index": name|None,
  "scale": int, "disp": int, "size": bits, "rip_target": int|None}``

An unsupported instruction decodes as a single ``unknown`` byte so a
linear sweep never crashes and never hangs; callers count those.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["Insn", "decode", "decode_one", "REG64", "CC_NAMES"]

REG64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
_REG32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
          "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"]
_REG16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
          "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"]
_REG8_REX = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
             "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"]
_REG8_NOREX = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]

CC_NAMES = ["o", "no", "b", "ae", "e", "ne", "be", "a",
            "s", "ns", "p", "np", "l", "ge", "le", "g"]

_ALU = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
_SHIFT = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"]
_GROUP3 = ["test", "test", "not", "neg", "mul", "imul", "div", "idiv"]
_GROUP5 = ["inc", "dec", "call", "callf", "jmp", "jmpf", "push", "push"]
_SEG = {0x26: "es", 0x2E: "cs", 0x36: "ss", 0x3E: "ds",
        0x64: "fs", 0x65: "gs"}


@dataclass
class Insn:
    addr: int
    size: int
    mnemonic: str
    operands: list = field(default_factory=list)
    unknown: bool = False
    raw: bytes = b""

    @property
    def end(self) -> int:
        return self.addr + self.size

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        ops = ", ".join(_fmt_op(o) for o in self.operands)
        return f"{self.addr:#x}: {self.mnemonic} {ops}".rstrip()


def _fmt_op(op: dict) -> str:
    kind = op.get("kind")
    if kind == "reg":
        return op["name"]
    if kind == "imm":
        return hex(op["value"])
    if kind == "mem":
        if op.get("rip_target") is not None:
            return f"[rip{op['disp']:+#x}]#{op['rip_target']:#x}"
        parts = []
        if op.get("base"):
            parts.append(op["base"])
        if op.get("index"):
            parts.append(f"{op['index']}*{op.get('scale', 1)}")
        if op.get("disp") or not parts:
            parts.append(f"{op.get('disp', 0):+#x}")
        return "[" + "+".join(parts) + "]"
    return "?"


def _reg_name(idx: int, size: int, rex_present: bool) -> str:
    if size == 64:
        return REG64[idx]
    if size == 32:
        return _REG32[idx]
    if size == 16:
        return _REG16[idx]
    if rex_present or idx >= 8:
        return _REG8_REX[idx]
    return _REG8_NOREX[idx]


class _Reader:
    __slots__ = ("data", "pos", "addr")

    def __init__(self, data: bytes, addr: int):
        self.data = data
        self.pos = 0
        self.addr = addr

    def u8(self) -> int:
        if self.pos >= len(self.data):
            raise _Truncated
        v = self.data[self.pos]
        self.pos += 1
        return v

    def peek(self, ahead: int = 0) -> int:
        i = self.pos + ahead
        return self.data[i] if i < len(self.data) else -1

    def bytes(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise _Truncated
        v = self.data[self.pos:self.pos + n]
        self.pos += n
        return v

    def imm(self, n: int, signed: bool = True) -> int:
        return int.from_bytes(self.bytes(n), "little", signed=signed)


class _Truncated(Exception):
    pass


class _Unknown(Exception):
    pass


def decode(data: bytes, addr: int = 0, max_insns: int = 100_000,
           bits: int = 64) -> list:
    """Linear-sweep decode ``data`` based at ``addr``.

    Unknown/truncated bytes become 1-byte ``unknown`` instructions, so
    the sweep always terminates and covers every byte exactly once.
    """
    out = []
    pos = 0
    n = len(data)
    while pos < n and len(out) < max_insns:
        insn = decode_one(data[pos:], addr + pos, bits=bits)
        if insn.size <= 0:  # defensive; decode_one never returns this
            insn = Insn(addr + pos, 1, "unknown", [], True, data[pos:pos + 1])
        out.append(insn)
        pos += insn.size
    return out


def decode_one(data: bytes, addr: int = 0, bits: int = 64) -> Insn:
    """Decode a single instruction at the start of ``data``."""
    if not data:
        return Insn(addr, 0, "unknown", [], True, b"")
    try:
        return _decode(data, addr, bits)
    except (_Truncated, _Unknown):
        return Insn(addr, 1, "unknown", [], True, data[:1])


def _decode(data: bytes, addr: int, bits: int = 64) -> Insn:
    r = _Reader(data, addr)
    operand_size = 32
    address_size = 64 if bits == 64 else 32
    prefix66 = False
    rep = None
    segment = None
    lock = False
    rex = 0
    # Legacy prefixes (bounded: at most 8, real code uses <= 4).
    for _ in range(8):
        b = r.peek()
        if b == 0x66:
            operand_size = 16
            prefix66 = True
        elif b == 0x67:
            address_size = 32 if bits == 64 else 16
        elif b == 0xF0:
            lock = True
        elif b == 0xF2:
            rep = "repne"
        elif b == 0xF3:
            rep = "rep"
        elif b in _SEG:
            segment = _SEG[b]
        else:
            break
        r.u8()
    if bits == 64 and 0x40 <= r.peek() <= 0x4F:
        rex = r.u8()
    rex_w = bool(rex & 0x08)
    rex_r = bool(rex & 0x04)
    rex_x = bool(rex & 0x02)
    rex_b = bool(rex & 0x01)
    if rex_w:
        operand_size = 64

    ctx = _Ctx(r, addr, operand_size, address_size, rex, rex_r, rex_x,
               rex_b, rep, segment, lock, prefix66, bits)
    opcode = r.u8()

    # VEX / EVEX: length-correct coarse decode.
    if opcode == 0xC5 and not rex and bits == 64:
        r.u8()  # vex byte 2
        op = r.u8()
        return ctx.finish("vex", ctx.modrm_operands(op, 32))
    if opcode == 0xC4 and not rex and bits == 64:
        r.u8(); r.u8()
        op = r.u8()
        return ctx.finish("vex", ctx.modrm_operands(op, 32))
    if opcode == 0x62 and not rex and bits == 64:
        r.u8(); r.u8(); r.u8()
        op = r.u8()
        return ctx.finish("evex", ctx.modrm_operands(op, 32))

    if opcode == 0x0F:
        return _decode_0f(ctx)

    # ALU block 0x00-0x3D: op = opcode>>3, form = opcode&7.
    if opcode <= 0x3D and (opcode & 7) <= 5 and opcode not in (0x0F,):
        # 0x06/0x07/0x0E/0x16... segment push/pop are invalid in 64-bit;
        # forms 6/7 already excluded above.
        name = _ALU[opcode >> 3]
        form = opcode & 7
        if form <= 3:
            size = 8 if form % 2 == 0 else operand_size
            rm, reg = ctx.modrm(size)
            ops = [rm, reg] if form < 2 else [reg, rm]
            return ctx.finish(name, ops)
        if form == 4:
            return ctx.finish(name, [ctx.reg_op(0, 8),
                                     {"kind": "imm", "value": r.imm(1, False)}])
        # form == 5
        n = 2 if operand_size == 16 else 4
        return ctx.finish(name, [ctx.reg_op(0, operand_size),
                                 {"kind": "imm", "value": r.imm(n)}])

    if bits == 32 and 0x40 <= opcode <= 0x4F:
        name = "inc" if opcode < 0x48 else "dec"
        return ctx.finish(name, [ctx.reg_op(opcode & 7, operand_size)])
    if 0x50 <= opcode <= 0x57:
        return ctx.finish("push", [ctx.reg_op(
            (opcode - 0x50) | (8 if rex_b else 0),
            64 if bits == 64 else 32)])
    if 0x58 <= opcode <= 0x5F:
        return ctx.finish("pop", [ctx.reg_op(
            (opcode - 0x58) | (8 if rex_b else 0),
            64 if bits == 64 else 32)])
    if opcode == 0x63 and bits == 32:  # arpl
        rm, reg = ctx.modrm(16)
        return ctx.finish("arpl", [rm, reg])
    if opcode == 0x63:  # movsxd
        rm, reg = ctx.modrm(32)
        reg = {"kind": "reg", "name": _reg_name(
            REG64.index(reg["name"]) if reg["name"] in REG64 else
            _REG32.index(reg["name"]), operand_size, bool(rex)),
            "size": operand_size}
        return ctx.finish("movsxd", [reg, rm])
    if opcode == 0x68:
        return ctx.finish("push", [{"kind": "imm", "value": r.imm(4)}])
    if opcode == 0x6A:
        return ctx.finish("push", [{"kind": "imm", "value": r.imm(1)}])
    if opcode in (0x69, 0x6B):
        rm, reg = ctx.modrm(operand_size)
        n = 4 if opcode == 0x69 else 1
        return ctx.finish("imul", [reg, rm, {"kind": "imm", "value": r.imm(n)}])
    if 0x70 <= opcode <= 0x7F:
        rel = r.imm(1)
        target = addr + r.pos + rel
        return ctx.finish("j" + CC_NAMES[opcode - 0x70],
                          [{"kind": "imm", "value": target}])
    if opcode in (0x80, 0x81, 0x83):
        size = 8 if opcode == 0x80 else operand_size
        rm, regfield = ctx.modrm(size, regfield_only=True)
        name = _ALU[regfield]
        if opcode == 0x81:
            value = r.imm(2 if operand_size == 16 else 4)
        elif opcode == 0x83:
            value = r.imm(1)
        else:
            value = r.imm(1, False)
        return ctx.finish(name, [rm, {"kind": "imm", "value": value}])
    if opcode in (0x84, 0x85):
        size = 8 if opcode == 0x84 else operand_size
        rm, reg = ctx.modrm(size)
        return ctx.finish("test", [rm, reg])
    if opcode in (0x86, 0x87):
        size = 8 if opcode == 0x86 else operand_size
        rm, reg = ctx.modrm(size)
        return ctx.finish("xchg", [rm, reg])
    if opcode in (0x88, 0x89, 0x8A, 0x8B):
        size = 8 if opcode in (0x88, 0x8A) else operand_size
        rm, reg = ctx.modrm(size)
        ops = [rm, reg] if opcode in (0x88, 0x89) else [reg, rm]
        return ctx.finish("mov", ops)
    if opcode == 0x8D:
        rm, reg = ctx.modrm(operand_size)
        if rm["kind"] != "mem":
            raise _Unknown
        return ctx.finish("lea", [reg, rm])
    if opcode == 0x8F:
        rm, regfield = ctx.modrm(64 if bits == 64 else 32,
                                  regfield_only=True)
        if regfield != 0:
            raise _Unknown
        return ctx.finish("pop", [rm])
    if opcode == 0x90:
        if rex_b:
            return ctx.finish("xchg", [ctx.reg_op(0, operand_size),
                                       ctx.reg_op(8, operand_size)])
        return ctx.finish("nop", [])
    if 0x91 <= opcode <= 0x97:
        idx = (opcode - 0x90) | (8 if rex_b else 0)
        return ctx.finish("xchg", [ctx.reg_op(0, operand_size),
                                   ctx.reg_op(idx, operand_size)])
    if opcode == 0x98:
        return ctx.finish("cdqe" if operand_size == 64 else "cwde", [])
    if opcode == 0x99:
        return ctx.finish("cqo" if operand_size == 64 else "cdq", [])
    if opcode in (0x9C, 0x9D):
        return ctx.finish("pushf" if opcode == 0x9C else "popf", [])
    if opcode in (0xA8, 0xA9):
        size = 8 if opcode == 0xA8 else operand_size
        n = 1 if opcode == 0xA8 else (2 if operand_size == 16 else 4)
        return ctx.finish("test", [ctx.reg_op(0, size),
                                   {"kind": "imm", "value": r.imm(n, False)}])
    if opcode in (0xA0, 0xA1, 0xA2, 0xA3):
        size = 8 if opcode in (0xA0, 0xA2) else operand_size
        disp = r.imm(8 if address_size == 64 else 4, False)
        mem = {"kind": "mem", "base": None, "index": None, "scale": 1,
               "disp": disp, "size": size, "rip_target": disp}
        reg = ctx.reg_op(0, size)
        return ctx.finish("mov", [reg, mem] if opcode in (0xA0, 0xA1)
                          else [mem, reg])
    if opcode in (0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD,
                  0xAE, 0xAF):
        names = {0xA4: "movsb", 0xA5: "movs", 0xA6: "cmpsb", 0xA7: "cmps",
                 0xAA: "stosb", 0xAB: "stos", 0xAC: "lodsb", 0xAD: "lods",
                 0xAE: "scasb", 0xAF: "scas"}
        return ctx.finish(names[opcode], [])
    if 0xB0 <= opcode <= 0xB7:
        idx = (opcode - 0xB0) | (8 if rex_b else 0)
        return ctx.finish("mov", [ctx.reg_op(idx, 8),
                                  {"kind": "imm", "value": r.imm(1, False)}])
    if 0xB8 <= opcode <= 0xBF:
        idx = (opcode - 0xB8) | (8 if rex_b else 0)
        if operand_size == 64:
            value = r.imm(8, False)
        elif operand_size == 16:
            value = r.imm(2, False)
        else:
            value = r.imm(4, False)
        return ctx.finish("mov", [ctx.reg_op(idx, operand_size),
                                  {"kind": "imm", "value": value}])
    if opcode in (0xC0, 0xC1):
        size = 8 if opcode == 0xC0 else operand_size
        rm, regfield = ctx.modrm(size, regfield_only=True)
        return ctx.finish(_SHIFT[regfield],
                          [rm, {"kind": "imm", "value": r.imm(1, False)}])
    if opcode == 0xC2:
        return ctx.finish("ret", [{"kind": "imm", "value": r.imm(2, False)}])
    if opcode == 0xC3:
        return ctx.finish("ret", [])
    if opcode in (0xC6, 0xC7):
        size = 8 if opcode == 0xC6 else operand_size
        rm, regfield = ctx.modrm(size, regfield_only=True)
        if regfield != 0:
            raise _Unknown
        n = 1 if opcode == 0xC6 else (2 if operand_size == 16 else 4)
        return ctx.finish("mov", [rm, {"kind": "imm", "value": r.imm(n)}])
    if opcode == 0xC9:
        return ctx.finish("leave", [])
    if opcode == 0xCC:
        return ctx.finish("int3", [])
    if opcode == 0xCD:
        return ctx.finish("int", [{"kind": "imm", "value": r.imm(1, False)}])
    if opcode in (0xD0, 0xD1, 0xD2, 0xD3):
        size = 8 if opcode in (0xD0, 0xD2) else operand_size
        rm, regfield = ctx.modrm(size, regfield_only=True)
        count = ({"kind": "imm", "value": 1} if opcode in (0xD0, 0xD1)
                 else ctx.reg_op(1, 8))
        return ctx.finish(_SHIFT[regfield], [rm, count])
    if opcode in (0xD6,):
        return ctx.finish("salc", [])
    if opcode == 0xD7:
        return ctx.finish("xlat", [])
    if 0xD8 <= opcode <= 0xDF:  # x87: modrm present, coarse
        rm, regfield = ctx.modrm(64 if bits == 64 else 32,
                                  regfield_only=True)
        return ctx.finish("x87", [rm])
    if 0xE0 <= opcode <= 0xE3:
        names = ["loopne", "loope", "loop", "jrcxz"]
        rel = r.imm(1)
        return ctx.finish(names[opcode - 0xE0],
                          [{"kind": "imm", "value": addr + r.pos + rel}])
    if opcode in (0xE4, 0xE5, 0xE6, 0xE7):
        names = {0xE4: "in", 0xE5: "in", 0xE6: "out", 0xE7: "out"}
        return ctx.finish(names[opcode],
                          [{"kind": "imm", "value": r.imm(1, False)}])
    if opcode == 0xE8:
        rel = r.imm(4)
        return ctx.finish("call", [{"kind": "imm", "value": addr + r.pos + rel}])
    if opcode == 0xE9:
        rel = r.imm(4)
        return ctx.finish("jmp", [{"kind": "imm", "value": addr + r.pos + rel}])
    if opcode == 0xEB:
        rel = r.imm(1)
        return ctx.finish("jmp", [{"kind": "imm", "value": addr + r.pos + rel}])
    if opcode in (0xEC, 0xED, 0xEE, 0xEF):
        return ctx.finish("in" if opcode in (0xEC, 0xED) else "out", [])
    if opcode == 0xF1:
        return ctx.finish("int1", [])
    if opcode == 0xF4:
        return ctx.finish("hlt", [])
    if opcode == 0xF5:
        return ctx.finish("cmc", [])
    if opcode in (0xF6, 0xF7):
        size = 8 if opcode == 0xF6 else operand_size
        rm, regfield = ctx.modrm(size, regfield_only=True)
        name = _GROUP3[regfield]
        ops = [rm]
        if regfield in (0, 1):
            n = 1 if opcode == 0xF6 else (2 if operand_size == 16 else 4)
            ops.append({"kind": "imm", "value": r.imm(n, False)})
        return ctx.finish(name, ops)
    if opcode in (0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD):
        names = {0xF8: "clc", 0xF9: "stc", 0xFA: "cli", 0xFB: "sti",
                 0xFC: "cld", 0xFD: "std"}
        return ctx.finish(names[opcode], [])
    if opcode == 0xFE:
        rm, regfield = ctx.modrm(8, regfield_only=True)
        if regfield > 1:
            raise _Unknown
        return ctx.finish("inc" if regfield == 0 else "dec", [rm])
    if opcode == 0xFF:
        rm, regfield = ctx.modrm(64 if bits == 64 else 32,
                                  regfield_only=True)
        return ctx.finish(_GROUP5[regfield], [rm])
    raise _Unknown


def _decode_0f(ctx: "_Ctx") -> Insn:
    r = ctx.r
    addr = ctx.addr
    op = r.u8()
    if 0x80 <= op <= 0x8F:
        rel = r.imm(4)
        return ctx.finish("j" + CC_NAMES[op - 0x80],
                          [{"kind": "imm", "value": addr + r.pos + rel}])
    if 0x90 <= op <= 0x9F:  # setcc
        rm, _ = ctx.modrm(8, regfield_only=True)
        return ctx.finish("set" + CC_NAMES[op - 0x90], [rm])
    if op in (0xB6, 0xB7, 0xBE, 0xBF):
        src_size = 8 if op in (0xB6, 0xBE) else 16
        rm, reg = ctx.modrm(src_size)
        reg = {"kind": "reg",
               "name": _reg_name(_reg_index(reg["name"]),
                                 ctx.operand_size, bool(ctx.rex)),
               "size": ctx.operand_size}
        name = "movzx" if op in (0xB6, 0xB7) else "movsx"
        return ctx.finish(name, [reg, rm])
    if op == 0xAF:  # imul reg, rm
        rm, reg = ctx.modrm(ctx.operand_size)
        return ctx.finish("imul", [reg, rm])
    if op in (0xA3, 0xAB, 0xB3, 0xBB):  # bt/bts/btr/btc
        rm, reg = ctx.modrm(ctx.operand_size)
        names = {0xA3: "bt", 0xAB: "bts", 0xB3: "btr", 0xBB: "btc"}
        return ctx.finish(names[op], [rm, reg])
    if op == 0xBA:  # bt group imm8
        rm, regfield = ctx.modrm(ctx.operand_size, regfield_only=True)
        names = {4: "bt", 5: "bts", 6: "btr", 7: "btc"}
        if regfield not in names:
            raise _Unknown
        return ctx.finish(names[regfield],
                          [rm, {"kind": "imm", "value": r.imm(1, False)}])
    if op in (0xA4, 0xAC):  # shld/shrd imm8
        rm, reg = ctx.modrm(ctx.operand_size)
        return ctx.finish("shld" if op == 0xA4 else "shrd",
                          [rm, reg, {"kind": "imm", "value": r.imm(1, False)}])
    if op in (0xA5, 0xAD):
        rm, reg = ctx.modrm(ctx.operand_size)
        return ctx.finish("shld" if op == 0xA5 else "shrd", [rm, reg])
    if 0x40 <= op <= 0x4F:  # cmovcc
        rm, reg = ctx.modrm(ctx.operand_size)
        return ctx.finish("cmov" + CC_NAMES[op - 0x40], [reg, rm])
    if op == 0x1F:  # nop rm
        rm, _ = ctx.modrm(ctx.operand_size, regfield_only=True)
        return ctx.finish("nop", [rm])
    if op == 0x1E:
        # endbr64/endbr32: F3 0F 1E FA/FB; other forms are hint nops
        # with a ModRM byte.
        b = r.peek()
        if ctx.rep == "rep" and b in (0xFA, 0xFB):
            r.u8()
            return ctx.finish("endbr64" if b == 0xFA else "endbr32", [])
        rm, _ = ctx.modrm(ctx.operand_size, regfield_only=True)
        return ctx.finish("nop", [rm])
    if op == 0x0B:
        return ctx.finish("ud2", [])
    if op == 0xFF:
        return ctx.finish("ud0", [])
    if op == 0x05:
        return ctx.finish("syscall", [])
    if op == 0x07:
        return ctx.finish("sysret", [])
    if op == 0x31:
        return ctx.finish("rdtsc", [])
    if op == 0xA2:
        return ctx.finish("cpuid", [])
    if op in (0xA8, 0xA9):
        return ctx.finish("push" if op == 0xA8 else "pop",
                          [{"kind": "reg", "name": "gs", "size": 64}])
    if op in (0xA0, 0xA1):
        return ctx.finish("push" if op == 0xA0 else "pop",
                          [{"kind": "reg", "name": "fs", "size": 64}])
    if 0xC8 <= op <= 0xCF:  # bswap
        idx = (op - 0xC8) | (8 if ctx.rex_b else 0)
        return ctx.finish("bswap", [ctx.reg_op(idx, ctx.operand_size)])
    if op == 0xB8:  # popcnt (F3) / jmpe
        rm, reg = ctx.modrm(ctx.operand_size)
        return ctx.finish("popcnt", [reg, rm])
    if op in (0xBC, 0xBD):  # bsf/bsr (tzcnt/lzcnt with prefixes)
        rm, reg = ctx.modrm(ctx.operand_size)
        return ctx.finish("bsf" if op == 0xBC else "bsr", [reg, rm])
    if op == 0xC0 or op == 0xC1:  # xadd
        size = 8 if op == 0xC0 else ctx.operand_size
        rm, reg = ctx.modrm(size)
        return ctx.finish("xadd", [rm, reg])
    if op in (0xB0, 0xB1):  # cmpxchg
        size = 8 if op == 0xB0 else ctx.operand_size
        rm, reg = ctx.modrm(size)
        return ctx.finish("cmpxchg", [rm, reg])
    if op == 0xAE:  # fxsave/mfence family: ModRM decides
        rm, regfield = ctx.modrm(64 if ctx.bits == 64 else 32,
                                  regfield_only=True)
        names = {5: "lfence", 6: "mfence", 7: "sfence"}
        if rm["kind"] == "reg" and regfield in names:
            return ctx.finish(names[regfield], [])
        return ctx.finish("fxsave", [rm])
    if op == 0x38:  # three-byte SSSE3/SSE4: opcode + ModRM
        r.u8()
        rm, reg = ctx.modrm(128)
        return ctx.finish("sse38", [reg, rm])
    if op == 0x3A:
        r.u8()
        rm, reg = ctx.modrm(128)
        return ctx.finish("sse3a", [reg, rm,
                                    {"kind": "imm", "value": r.imm(1, False)}])
    # Common SSE / MMX two-operand forms: ModRM present, coarse operands.
    _SSE_RM = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x28, 0x29,
               0x2A, 0x2C, 0x2D, 0x2E, 0x2F, 0x51, 0x52, 0x53, 0x54, 0x55,
               0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
               0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
               0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71, 0x72, 0x73,
               0x74, 0x75, 0x76, 0x7C, 0x7D, 0x7E, 0x7F, 0xC2, 0xC4, 0xC5,
               0xC6, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8,
               0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF, 0xE0, 0xE1, 0xE2,
               0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC,
               0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6,
               0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE}
    if op in (0x6E, 0x7E):
        # movd/movq between xmm and GPR/memory.
        gpr_size = 64 if ctx.operand_size == 64 else 32
        rm, reg = ctx.modrm(gpr_size)
        # modrm() named the reg field as a GPR; it is the xmm register.
        reg = {"kind": "reg",
               "name": f"xmm{_reg_index(reg['name'])}", "size": 128}
        ops = [rm, reg] if op == 0x7E else [reg, rm]
        return ctx.finish("movq" if gpr_size == 64 else "movd", ops)
    if op in (0x2A, 0x2C, 0x2D):
        # cvtsi2ss/sd (xmm, GPR) and cvttss2si/cvtss2si (GPR, xmm).
        gpr_size = 64 if ctx.operand_size == 64 else 32
        if op == 0x2A:
            rm, reg = ctx.modrm(gpr_size)
            reg = {"kind": "reg",
                   "name": f"xmm{_reg_index(reg['name'])}", "size": 128}
            return ctx.finish("cvtsi2ss", [reg, rm])
        rm, reg = ctx.modrm(128)
        reg = ctx.reg_op(_reg_index(reg["name"]), gpr_size)
        return ctx.finish("cvttss2si" if op == 0x2C else "cvtss2si",
                          [reg, rm])
    if op in _SSE_RM:
        rm, reg = ctx.modrm(128)
        # Store forms write rm from the xmm register.
        if op in (0x11, 0x17, 0x13, 0x29, 0x7E, 0x7F, 0xD6, 0xE7):
            ops = [rm, reg]
        else:
            ops = [reg, rm]
        if op in (0x70, 0x71, 0x72, 0x73, 0xC2, 0xC4, 0xC5, 0xC6):
            ops.append({"kind": "imm", "value": r.imm(1, False)})
        names = {0x28: "movaps", 0x29: "movaps", 0x57: "xorps",
                 0xEF: "pxor", 0x6E: "movd", 0x7E: "movd", 0xD6: "movq",
                 0x2A: "cvtsi2ss", 0x2C: "cvttss2si", 0x2D: "cvtss2si",
                 0x2E: "ucomiss", 0x2F: "comiss", 0x12: "movhlps",
                 0x13: "movlps", 0x16: "movhps", 0x17: "movhps",
                 0x6C: "punpcklqdq", 0x6F: "movdqa", 0x7F: "movdqa"}
        name = names.get(op, "sse")
        if op in (0x10, 0x11):
            if ctx.rep == "rep":
                name = "movss"
            elif ctx.rep == "repne":
                name = "movsd"
            elif ctx.prefix66:
                name = "movupd"
            else:
                name = "movups"
        elif op in (0x6F, 0x7F) and ctx.rep == "rep":
            name = "movdqu"
        elif op == 0x12 and rm["kind"] == "mem":
            name = "movlps"
        return ctx.finish(name, ops)
    if op == 0x77:
        return ctx.finish("emms", [])
    raise _Unknown


def _reg_index(name: str) -> int:
    for table in (REG64, _REG32, _REG16, _REG8_REX, _REG8_NOREX):
        if name in table:
            return table.index(name)
    return 0


class _Ctx:
    __slots__ = ("r", "addr", "operand_size", "address_size", "rex",
                 "rex_r", "rex_x", "rex_b", "rep", "segment", "lock",
                 "_pending_rip", "prefix66", "bits")

    def __init__(self, r, addr, operand_size, address_size, rex,
                 rex_r, rex_x, rex_b, rep, segment, lock, prefix66=False,
                 bits=64):
        self.r = r
        self.addr = addr
        self.operand_size = operand_size
        self.address_size = address_size
        self.rex = rex
        self.rex_r = rex_r
        self.rex_x = rex_x
        self.rex_b = rex_b
        self.rep = rep
        self.segment = segment
        self.lock = lock
        self.prefix66 = prefix66
        self.bits = bits
        self._pending_rip = []

    def finish(self, mnemonic: str, operands: list) -> Insn:
        size = self.r.pos
        if size > 15:
            raise _Unknown
        for mem in self._pending_rip:
            mem["rip_target"] = self.addr + size + mem.pop("rip_disp")
        return Insn(self.addr, size, mnemonic, operands, False,
                    self.r.data[:size])

    def reg_op(self, idx: int, size: int) -> dict:
        if size == 128:
            return {"kind": "reg", "name": f"xmm{idx}", "size": 128}
        return {"kind": "reg",
                "name": _reg_name(idx, size, bool(self.rex)),
                "size": size}

    def modrm_operands(self, opcode: int, size: int) -> list:
        rm, reg = self.modrm(size)
        return [reg, rm]

    def modrm(self, size: int, regfield_only: bool = False):
        """Parse ModRM (+SIB/disp). Returns (rm_operand, reg_operand|field)."""
        r = self.r
        modrm = r.u8()
        mod = modrm >> 6
        regfield = ((modrm >> 3) & 7) | (8 if self.rex_r else 0)
        rm = (modrm & 7) | (8 if self.rex_b else 0)
        if regfield_only:
            reg = (modrm >> 3) & 7
        else:
            reg = self.reg_op(regfield, size)
        if mod == 3:
            return self.reg_op(rm, size), reg
        base = None
        index = None
        scale = 1
        disp = 0
        rip = False
        rm_low = modrm & 7
        if rm_low == 4:  # SIB
            sib = r.u8()
            scale = 1 << (sib >> 6)
            index_idx = ((sib >> 3) & 7) | (8 if self.rex_x else 0)
            base_idx = (sib & 7) | (8 if self.rex_b else 0)
            addr_regs = REG64 if self.bits == 64 else _REG32
            if ((sib >> 3) & 7) != 4 or self.rex_x:
                index = addr_regs[index_idx]
            if (sib & 7) == 5 and mod == 0:
                disp = r.imm(4)
                base = None
            else:
                base = addr_regs[base_idx]
        elif rm_low == 5 and mod == 0:
            if self.bits == 64:
                rip = True
                disp = r.imm(4)
            else:
                # 32-bit: disp32 alone is an absolute address.
                disp = r.imm(4, False)
                base = None
        else:
            base = (REG64 if self.bits == 64 else _REG32)[rm]
        if mod == 1:
            disp = r.imm(1)
        elif mod == 2:
            disp = r.imm(4)
        mem = {"kind": "mem", "base": base, "index": index,
               "scale": scale, "disp": disp, "size": size,
               "rip_target": None}
        if self.segment:
            mem["segment"] = self.segment
        if rip:
            mem["rip_disp"] = disp
            self._pending_rip.append(mem)
        elif self.bits == 32 and base is None and index is None:
            mem["rip_target"] = disp & 0xFFFFFFFF
        return mem, reg
