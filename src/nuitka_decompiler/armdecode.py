"""Pure-stdlib AArch64 / ARM32 (ARM + Thumb) pattern decoder.

This is deliberately *not* a full disassembler.  It decodes the
instruction subset that compiled-module code uses to call helpers and
to reference constants/strings, which is what the lifting stage uses
(the built-in decoder is the only disassembler) and what the
architecture tests measure:

AArch64: ``bl``/``b``/``b.cond``/``cbz``/``cbnz``/``tbz``/``tbnz``,
``blr``/``br``/``ret``, ``adrp``/``adr``, ``add``/``sub`` immediate,
``movz``/``movk``/``movn``, ``ldr``/``str`` unsigned-immediate and
literal forms, ``ldp``/``stp``, ``cmp``/``tst`` (subs/ands immediate),
``nop``.  Everything else is a 4-byte ``other`` instruction, so a
linear sweep always terminates and covers every word exactly once.

ARM32: ARM-state ``bl``/``b``/``blx``(imm), ``bx``/``blx`` register,
``ldr``/``str`` immediate (incl. PC-relative literal loads),
``mov``/``add``/``sub``/``cmp`` immediate, ``push``/``pop``; Thumb
16-bit ``bl`` is the 32-bit Thumb-2 form, plus ``b``/``b.cond``,
``bx``/``blx``, ``ldr`` literal, ``movs``/``adds``/``subs``/``cmp``
immediate, ``push``/``pop``, and the Thumb-2 ``bl``/``b.w``/``movw``/
``movt``/``ldr.w`` literal forms.  Unknown halfwords decode as 2-byte
``other``.

:func:`lift_arch_functions` turns those decodings into the same event
shape :mod:`nuitka_decompiler.lift` produces (``call``, ``branch``,
``return``, ``string_ref``), resolving direct call targets through the
PLT/IAT map and function table from
:func:`nuitka_decompiler.native.analyze_native`, and tracking
``adrp``+``add``/``ldr`` (AArch64) and literal-pool loads (ARM32) so
references into known strings / the constants blob are named.  No
target is ever invented: an unresolved indirect call is reported with
its register operand only.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

__all__ = [
    "ArmInsn",
    "decode_aarch64",
    "decode_arm32",
    "lift_arch_functions",
]

_MAX_INSNS = 200_000
_MAX_FUNCTIONS = 4000
_MAX_EVENTS = 1000
_MAX_FUNC_BYTES = 256 * 1024

_CC = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
       "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]


@dataclass
class ArmInsn:
    addr: int
    size: int
    mnemonic: str
    operands: list = field(default_factory=list)
    raw: bytes = b""

    @property
    def end(self) -> int:
        return self.addr + self.size

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        ops = ", ".join(str(o.get("name", o.get("value", "?")))
                        if isinstance(o, dict) else str(o)
                        for o in self.operands)
        return "%#x: %s %s" % (self.addr, self.mnemonic, ops)


def _reg(name: str) -> dict:
    return {"kind": "reg", "name": name}


def _imm(value: int) -> dict:
    return {"kind": "imm", "value": value}


def _mem(base, disp: int, target=None) -> dict:
    return {"kind": "mem", "base": base, "disp": disp, "target": target}


def _xreg(n: int, sp_ok: bool = False) -> str:
    if n == 31:
        return "sp" if sp_ok else "xzr"
    return "x%d" % n


def _sign_extend(value: int, bits: int) -> int:
    if value >> (bits - 1):
        value -= 1 << bits
    return value


# --------------------------------------------------------------- AArch64

def _decode_a64_word(word: int, addr: int, raw: bytes) -> ArmInsn:
    def insn(mnemonic, operands=()):
        return ArmInsn(addr, 4, mnemonic, list(operands), raw)

    # BL / B (imm26)
    if word & 0x7C000000 == 0x14000000:
        target = addr + (_sign_extend(word & 0x03FFFFFF, 26) << 2)
        return insn("bl" if word >> 31 else "b", [_imm(target)])
    # B.cond
    if word & 0xFF000010 == 0x54000000:
        target = addr + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
        return insn("b." + _CC[word & 0xF], [_imm(target)])
    # CBZ / CBNZ
    if word & 0x7E000000 == 0x34000000:
        target = addr + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
        name = "cbnz" if word & 0x01000000 else "cbz"
        rd = _xreg(word & 0x1F) if word >> 31 else "w%d" % (word & 0x1F)
        return insn(name, [_reg(rd), _imm(target)])
    # TBZ / TBNZ
    if word & 0x7E000000 == 0x36000000:
        target = addr + (_sign_extend((word >> 5) & 0x3FFF, 14) << 2)
        bit = ((word >> 26) & 0x20) | ((word >> 19) & 0x1F)
        name = "tbnz" if word & 0x01000000 else "tbz"
        return insn(name, [_reg(_xreg(word & 0x1F)), _imm(bit),
                           _imm(target)])
    # BR / BLR / RET
    if word & 0xFFFFFC1F in (0xD61F0000, 0xD63F0000, 0xD65F0000):
        rn = (word >> 5) & 0x1F
        name = {0xD61F0000: "br", 0xD63F0000: "blr",
                0xD65F0000: "ret"}[word & 0xFFFFFC1F]
        return insn(name, [_reg(_xreg(rn))])
    # ADR / ADRP
    if word & 0x1F000000 == 0x10000000:
        imm = _sign_extend(((word >> 3) & 0x1FFFFC) | ((word >> 29) & 3), 21)
        rd = _xreg(word & 0x1F)
        if word >> 31:  # ADRP: page base of PC + imm<<12
            target = (addr & ~0xFFF) + (imm << 12)
            return insn("adrp", [_reg(rd), _imm(target)])
        return insn("adr", [_reg(rd), _imm(addr + imm)])
    # ADD/SUB immediate (incl. CMP = SUBS with Rd=xzr)
    if word & 0x1F000000 == 0x11000000:
        sf = word >> 31
        is_sub = bool(word & 0x40000000)
        set_flags = bool(word & 0x20000000)
        shift = 12 if (word >> 22) & 3 == 1 else 0
        imm = ((word >> 10) & 0xFFF) << shift
        rn, rd = (word >> 5) & 0x1F, word & 0x1F
        if set_flags and rd == 31:
            return insn("cmp", [_reg(_xreg(rn, True)), _imm(imm)])
        name = ("subs" if set_flags else "sub") if is_sub else \
            ("adds" if set_flags else "add")
        fmt = _xreg if sf else (lambda n, sp=False: "sp" if n == 31 and sp
                                else "w%d" % n)
        return insn(name, [_reg(fmt(rd, True)), _reg(fmt(rn, True)),
                           _imm(imm)])
    # MOVZ / MOVK / MOVN (wide immediate)
    if word & 0x1F800000 == 0x12800000:
        opc = (word >> 29) & 3
        shift = ((word >> 21) & 3) * 16
        imm = (word >> 5) & 0xFFFF
        name = {0: "movn", 2: "movz", 3: "movk"}.get(opc, "movwide")
        return insn(name, [_reg(_xreg(word & 0x1F)), _imm(imm << shift),
                           _imm(shift)])
    # LDR literal (32/64-bit and PRFM): opc 00/01/11, V=0
    if word & 0x3B000000 == 0x18000000:
        opc = (word >> 30) & 3
        target = addr + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
        name = {0: "ldr", 1: "ldr", 2: "ldrsw", 3: "prfm"}[opc]
        rd = _xreg(word & 0x1F) if opc else "w%d" % (word & 0x1F)
        return insn(name, [_reg(rd), _mem("pc", target - addr, target)])
    # LDR/STR unsigned immediate, integer regs (size 0..3, V=0, opc 00/01)
    if word & 0x3B000000 == 0x39000000:
        size = (word >> 30) & 3
        is_load = bool(word & 0x00400000)
        imm = ((word >> 10) & 0xFFF) << size
        rn, rt = (word >> 5) & 0x1F, word & 0x1F
        reg = _xreg(rt) if size == 3 else "w%d" % rt
        return insn("ldr" if is_load else "str",
                    [_reg(reg), _mem(_xreg(rn, True), imm)])
    # LDP/STP signed offset, integer regs
    if word & 0x3A000000 == 0x28000000:
        is_load = bool(word & 0x00400000)
        scale = 3 if word >> 31 else 2
        imm = _sign_extend((word >> 15) & 0x7F, 7) << scale
        rn = (word >> 5) & 0x1F
        rt, rt2 = word & 0x1F, (word >> 10) & 0x1F
        fmt = _xreg if scale == 3 else (lambda n: "w%d" % n)
        return insn("ldp" if is_load else "stp",
                    [_reg(fmt(rt)), _reg(fmt(rt2)),
                     _mem(_xreg(rn, True), imm)])
    if word == 0xD503201F:
        return insn("nop")
    return insn("other")


def decode_aarch64(data: bytes, addr: int = 0,
                   max_insns: int = _MAX_INSNS) -> list:
    """Linear-sweep decode AArch64 ``data`` based at ``addr``."""
    out = []
    usable = len(data) - (len(data) % 4)
    for off in range(0, usable, 4):
        if len(out) >= max_insns:
            break
        word = struct.unpack_from("<I", data, off)[0]
        out.append(_decode_a64_word(word, addr + off, data[off:off + 4]))
    return out


# ----------------------------------------------------------------- ARM32

_ARM_REGS = ["r%d" % i for i in range(13)] + ["sp", "lr", "pc"]


def _decode_arm_word(word: int, addr: int, raw: bytes) -> ArmInsn:
    def insn(mnemonic, operands=()):
        return ArmInsn(addr, 4, mnemonic, list(operands), raw)

    cond = _CC[word >> 28] if word >> 28 != 0xF else ""
    suffix = "" if cond in ("", "al") else cond
    # BL / B / BLX immediate
    if word & 0x0E000000 == 0x0A000000:
        target = addr + 8 + (_sign_extend(word & 0xFFFFFF, 24) << 2)
        if word >> 28 == 0xF:  # BLX: H bit adds 2, target is Thumb
            target = addr + 8 + (_sign_extend(word & 0xFFFFFF, 24) << 2) \
                + (2 if word & 0x01000000 else 0)
            return insn("blx", [_imm(target | 1)])
        name = "bl" if word & 0x01000000 else "b"
        return insn(name + suffix, [_imm(target)])
    # BX / BLX register
    if word & 0x0FFFFFF0 == 0x012FFF10:
        return insn("bx" + suffix, [_reg(_ARM_REGS[word & 0xF])])
    if word & 0x0FFFFFF0 == 0x012FFF30:
        return insn("blx" + suffix, [_reg(_ARM_REGS[word & 0xF])])
    # MOVW / MOVT
    if word & 0x0FF00000 in (0x03000000, 0x03400000):
        imm = ((word >> 4) & 0xF000) | (word & 0xFFF)
        name = "movt" if word & 0x00400000 else "movw"
        return insn(name + suffix,
                    [_reg(_ARM_REGS[(word >> 12) & 0xF]), _imm(imm)])
    # LDR/STR immediate offset (incl. PC-relative literal)
    if word & 0x0C000000 == 0x04000000 and not word & 0x02000000:
        is_load = bool(word & 0x00100000)
        up = bool(word & 0x00800000)
        pre = bool(word & 0x01000000)
        rn, rd = (word >> 16) & 0xF, (word >> 12) & 0xF
        imm = word & 0xFFF
        disp = imm if up else -imm
        target = None
        if rn == 15 and pre:
            target = addr + 8 + disp
        return insn(("ldr" if is_load else "str") + suffix,
                    [_reg(_ARM_REGS[rd]),
                     _mem(_ARM_REGS[rn], disp, target)])
    # Data processing immediate: AND/EOR/SUB/ADD/CMP/MOV etc.
    if word & 0x0E000000 == 0x02000000:
        opcode = (word >> 21) & 0xF
        names = {0: "and", 1: "eor", 2: "sub", 4: "add", 8: "tst",
                 10: "cmp", 12: "orr", 13: "mov", 14: "bic", 15: "mvn"}
        if opcode in names:
            rot = ((word >> 8) & 0xF) * 2
            imm8 = word & 0xFF
            imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF \
                if rot else imm8
            rn, rd = (word >> 16) & 0xF, (word >> 12) & 0xF
            if opcode in (10, 8):
                return insn(names[opcode] + suffix,
                            [_reg(_ARM_REGS[rn]), _imm(imm)])
            if opcode in (13, 15):
                return insn(names[opcode] + suffix,
                            [_reg(_ARM_REGS[rd]), _imm(imm)])
            return insn(names[opcode] + suffix,
                        [_reg(_ARM_REGS[rd]), _reg(_ARM_REGS[rn]),
                         _imm(imm)])
    # PUSH / POP (STMDB sp! / LDMIA sp!)
    if word & 0x0FFF0000 in (0x092D0000, 0x08BD0000):
        regs = [_ARM_REGS[i] for i in range(16) if word >> i & 1]
        name = "push" if word & 0x0FFF0000 == 0x092D0000 else "pop"
        return insn(name + suffix,
                    [{"kind": "reglist", "value": regs}])
    if word & 0x0FFFFFFF == 0x0320F000:  # NOP (mov r0, r0 encoding space)
        return insn("nop")
    return insn("other")


def _decode_thumb(data: bytes, addr: int, max_insns: int) -> list:
    out = []
    off = 0
    while off + 2 <= len(data) and len(out) < max_insns:
        hw = struct.unpack_from("<H", data, off)[0]
        cur = addr + off

        def insn(mnemonic, operands=(), size=2):
            return ArmInsn(cur, size, mnemonic, list(operands),
                           data[off:off + size])

        # Thumb-2 32-bit (11101/11110/11111 prefixes): BL / B.W /
        # BLX / push.w / pop.w / addw / ldr.w / movw ...
        if hw & 0xE000 == 0xE000 and hw & 0x1800 and off + 4 <= len(data):
            hw2 = struct.unpack_from("<H", data, off + 2)[0]
            if hw2 & 0xD000 == 0xD000:  # BL
                s = (hw >> 10) & 1
                imm10 = hw & 0x3FF
                j1, j2 = (hw2 >> 13) & 1, (hw2 >> 11) & 1
                i1 = 1 - (j1 ^ s)
                i2 = 1 - (j2 ^ s)
                imm = (s << 24) | (i1 << 23) | (i2 << 22) | \
                    (imm10 << 12) | ((hw2 & 0x7FF) << 1)
                target = cur + 4 + _sign_extend(imm, 25)
                out.append(insn("bl", [_imm(target)], 4))
                off += 4
                continue
            if hw2 & 0xD000 == 0x9000:  # B.W (T3/T4 share this space)
                s = (hw >> 10) & 1
                imm10 = hw & 0x3FF
                j1, j2 = (hw2 >> 13) & 1, (hw2 >> 11) & 1
                if hw & 0x0400:  # T4 unconditional
                    i1 = 1 - (j1 ^ s)
                    i2 = 1 - (j2 ^ s)
                    imm = (s << 24) | (i1 << 23) | (i2 << 22) | \
                        (imm10 << 12) | ((hw2 & 0x7FF) << 1)
                    target = cur + 4 + _sign_extend(imm, 25)
                    out.append(insn("b.w", [_imm(target)], 4))
                else:  # T3 conditional
                    cond = (hw >> 6) & 0xF
                    imm = (s << 20) | (j2 << 19) | (j1 << 18) | \
                        ((hw & 0x3F) << 12) | ((hw2 & 0x7FF) << 1)
                    target = cur + 4 + _sign_extend(imm, 21)
                    out.append(insn("b" + _CC[cond] + ".w",
                                    [_imm(target)], 4))
                off += 4
                continue
            if hw2 & 0xD001 == 0xC000:  # BLX immediate
                s = (hw >> 10) & 1
                imm10 = hw & 0x3FF
                j1, j2 = (hw2 >> 13) & 1, (hw2 >> 11) & 1
                i1 = 1 - (j1 ^ s)
                i2 = 1 - (j2 ^ s)
                imm = (s << 24) | (i1 << 23) | (i2 << 22) | \
                    (imm10 << 12) | ((hw2 & 0x7FE) << 1)
                target = (cur + 4 + _sign_extend(imm, 25)) & ~3
                out.append(insn("blx", [_imm(target)], 4))
                off += 4
                continue
            # MOVW / MOVT (Thumb-2)
            if hw & 0xFBF0 == 0xF240 or hw & 0xFBF0 == 0xF2C0:
                imm = ((hw & 0x0400) << 1) | ((hw & 0x000F) << 12) | \
                    ((hw2 & 0x7000) >> 4) | (hw2 & 0x00FF)
                rd = (hw2 >> 8) & 0xF
                name = "movt" if hw & 0xFBF0 == 0xF2C0 else "movw"
                out.append(insn(name, [_reg(_ARM_REGS[rd]), _imm(imm)], 4))
                off += 4
                continue
            # LDR.W literal (PC-relative)
            if hw & 0xFF7F == 0xF85F:
                rt = (hw2 >> 12) & 0xF
                imm = hw2 & 0xFFF
                disp = imm if hw & 0x0080 else -imm
                target = ((cur + 4) & ~3) + disp
                out.append(insn("ldr.w", [_reg(_ARM_REGS[rt]),
                                          _mem("pc", disp, target)], 4))
                off += 4
                continue
            # PUSH.W / POP.W (STMDB/LDMIA sp!)
            if hw in (0xE92D, 0xE8BD):
                regs = [_ARM_REGS[i] for i in range(16) if hw2 >> i & 1]
                out.append(insn("push" if hw == 0xE92D else "pop",
                                [{"kind": "reglist", "value": regs}], 4))
                off += 4
                continue
            # ADDW / SUBW / CMPW immediate (imm12, no flag variant in
            # the plain forms; S bit distinguishes adds/subs/cmp)
            if hw & 0xFBF0 in (0xF100, 0xF110, 0xF1A0, 0xF1B0):
                imm = ((hw & 0x0400) << 1) | ((hw2 & 0x7000) >> 4) | \
                    (hw2 & 0x00FF)
                rn, rd = hw & 0xF, (hw2 >> 8) & 0xF
                base = hw & 0xFBF0
                if base == 0xF1B0:
                    out.append(insn("cmp", [_reg(_ARM_REGS[rn]),
                                            _imm(imm)], 4))
                else:
                    name = "sub" if base in (0xF1A0,) else "add"
                    if hw & 0x0010:
                        name += "s"
                    out.append(insn(name, [_reg(_ARM_REGS[rd]),
                                           _reg(_ARM_REGS[rn]),
                                           _imm(imm)], 4))
                off += 4
                continue
            # LDR.W / STR.W immediate (non-PC base)
            if hw & 0xFFF0 in (0xF8D0, 0xF8C0) and hw & 0xF != 0xF:
                rt = (hw2 >> 12) & 0xF
                out.append(insn("ldr.w" if hw & 0xFFF0 == 0xF8D0
                                else "str.w",
                                [_reg(_ARM_REGS[rt]),
                                 _mem(_ARM_REGS[hw & 0xF],
                                      hw2 & 0xFFF)], 4))
                off += 4
                continue
            # MOV.W register (ORR rd, xzr-equivalent r15 encoding)
            if hw & 0xFFF0 == 0xEA40 and hw & 0xF == 0xF:
                rd, rm = (hw2 >> 8) & 0xF, hw2 & 0xF
                out.append(insn("mov.w", [_reg(_ARM_REGS[rd]),
                                          _reg(_ARM_REGS[rm])], 4))
                off += 4
                continue
            out.append(insn("other32", [], 4))
            off += 4
            continue
        # 16-bit forms
        if hw & 0xF000 == 0xD000 and (hw >> 8) & 0xF < 0xE:
            target = cur + 4 + (_sign_extend(hw & 0xFF, 8) << 1)
            out.append(insn("b" + _CC[(hw >> 8) & 0xF], [_imm(target)]))
        elif hw & 0xF800 == 0xE000:
            target = cur + 4 + (_sign_extend(hw & 0x7FF, 11) << 1)
            out.append(insn("b", [_imm(target)]))
        elif hw & 0xFF00 == 0x4700:
            out.append(insn("bx", [_reg(_ARM_REGS[(hw >> 3) & 0xF])]))
        elif hw & 0xFF00 == 0x4780:
            out.append(insn("blx", [_reg(_ARM_REGS[(hw >> 3) & 0xF])]))
        elif hw & 0xF800 == 0x4800:  # LDR literal
            rt = (hw >> 8) & 7
            target = ((cur + 4) & ~3) + (hw & 0xFF) * 4
            out.append(insn("ldr", [_reg(_ARM_REGS[rt]),
                                    _mem("pc", target - cur, target)]))
        elif hw & 0xF800 == 0x2000:
            out.append(insn("movs", [_reg(_ARM_REGS[(hw >> 8) & 7]),
                                     _imm(hw & 0xFF)]))
        elif hw & 0xF800 == 0x3000:
            rd = _ARM_REGS[(hw >> 8) & 7]
            out.append(insn("adds", [_reg(rd), _reg(rd), _imm(hw & 0xFF)]))
        elif hw & 0xF800 == 0x3800:
            rd = _ARM_REGS[(hw >> 8) & 7]
            out.append(insn("subs", [_reg(rd), _reg(rd), _imm(hw & 0xFF)]))
        elif hw & 0xF800 == 0x2800:
            out.append(insn("cmp", [_reg(_ARM_REGS[(hw >> 8) & 7]),
                                    _imm(hw & 0xFF)]))
        elif hw & 0xFE00 == 0xB400:
            regs = [_ARM_REGS[i] for i in range(8) if hw >> i & 1]
            if hw & 0x0100:
                regs.append("lr")
            out.append(insn("push", [{"kind": "reglist", "value": regs}]))
        elif hw & 0xFE00 == 0xBC00:
            regs = [_ARM_REGS[i] for i in range(8) if hw >> i & 1]
            if hw & 0x0100:
                regs.append("pc")
            out.append(insn("pop", [{"kind": "reglist", "value": regs}]))
        elif hw & 0xFF00 == 0x4600:  # MOV register (incl. high regs)
            rd = ((hw >> 4) & 8) | (hw & 7)
            rm = (hw >> 3) & 0xF
            out.append(insn("mov", [_reg(_ARM_REGS[rd]),
                                    _reg(_ARM_REGS[rm])]))
        elif hw & 0xFF00 == 0x4400:  # ADD register
            rd = ((hw >> 4) & 8) | (hw & 7)
            rm = (hw >> 3) & 0xF
            out.append(insn("add", [_reg(_ARM_REGS[rd]),
                                    _reg(_ARM_REGS[rd]),
                                    _reg(_ARM_REGS[rm])]))
        elif hw & 0xFF00 == 0xB000:  # ADD/SUB sp, #imm7*4
            name = "sub" if hw & 0x0080 else "add"
            out.append(insn(name, [_reg("sp"), _reg("sp"),
                                   _imm((hw & 0x7F) * 4)]))
        elif hw & 0xF000 == 0x9000:  # STR/LDR sp-relative
            rt = (hw >> 8) & 7
            name = "ldr" if hw & 0x0800 else "str"
            out.append(insn(name, [_reg(_ARM_REGS[rt]),
                                   _mem("sp", (hw & 0xFF) * 4)]))
        elif hw & 0xF000 == 0x6000:  # STR/LDR immediate offset
            rt, rn = hw & 7, (hw >> 3) & 7
            name = "ldr" if hw & 0x0800 else "str"
            out.append(insn(name, [_reg(_ARM_REGS[rt]),
                                   _mem(_ARM_REGS[rn],
                                        ((hw >> 6) & 0x1F) * 4)]))
        elif hw & 0xF000 == 0xA000:  # ADR / ADD sp-relative address
            rd = (hw >> 8) & 7
            if hw & 0x0800:
                out.append(insn("add", [_reg(_ARM_REGS[rd]), _reg("sp"),
                                        _imm((hw & 0xFF) * 4)]))
            else:
                target = ((cur + 4) & ~3) + (hw & 0xFF) * 4
                out.append(insn("adr", [_reg(_ARM_REGS[rd]),
                                        _imm(target)]))
        elif hw == 0xBF00:
            out.append(insn("nop"))
        else:
            out.append(insn("other"))
        off += 2
    return out


def decode_arm32(data: bytes, addr: int = 0, thumb: bool = False,
                 max_insns: int = _MAX_INSNS) -> list:
    """Linear-sweep decode ARM32 ``data`` (ARM state, or Thumb)."""
    if thumb:
        return _decode_thumb(data, addr, max_insns)
    out = []
    usable = len(data) - (len(data) % 4)
    for off in range(0, usable, 4):
        if len(out) >= max_insns:
            break
        word = struct.unpack_from("<I", data, off)[0]
        out.append(_decode_arm_word(word, addr + off, data[off:off + 4]))
    return out


# ---------------------------------------------------------------- lifting

def _addr_to_offset(sections, addr):
    for s in sections or []:
        start, size = s.get("address", 0), s.get("size", 0)
        if size and start <= addr < start + size:
            return s.get("offset", 0) + (addr - start)
    return None


def _read_ptr(data, sections, addr, bits):
    off = _addr_to_offset(sections, addr)
    if off is None:
        return None
    size = 8 if bits == 64 else 4
    if off + size > len(data):
        return None
    return int.from_bytes(data[off:off + size], "little")


def lift_arch_functions(path, data: bytes, fmt: dict, native_info: dict,
                        constants_blob: dict | None = None) -> dict:
    """Lift call/branch/return/string-ref events for ARM-family code.

    Same result shape as ``lift.lift_functions``.  ``constants_blob``
    is the dict from ``native_info["constants_blob"]`` (or an
    ``{"address", "size"}`` pair); references into it are named.
    Works for aarch64 (``arm64``/``aarch64``) and arm32
    (``arm``/``armv7``/``arm32``); other arches return
    ``available: False`` with the reason.
    """
    fmt = fmt or {}
    native_info = native_info or {}
    arch = fmt.get("arch_canonical") or fmt.get("arch", "unknown")
    if arch in ("arm64", "aarch64"):
        family, bits = "aarch64", 64
    elif arch in ("arm", "armv7", "arm32"):
        family, bits = "arm32", 32
    else:
        return {"available": False,
                "reason": "armdecode does not handle arch %r" % arch,
                "functions": []}

    sections = native_info.get("sections") or []
    functions = native_info.get("functions") or []
    plt = {}
    for addr, name in (native_info.get("plt") or {}).items():
        try:
            plt[int(addr)] = str(name)
            plt[int(addr) & ~1] = str(name)  # Thumb bit tolerance
        except (TypeError, ValueError):
            continue
    iat = {}
    for addr, name in (native_info.get("iat") or {}).items():
        try:
            iat[int(addr)] = str(name)
        except (TypeError, ValueError):
            continue
    func_names = {}
    for f in functions:
        if f.get("address"):
            func_names[f["address"]] = f["name"]
            func_names[f["address"] & ~1] = f["name"]
    strings_by_addr = {}
    for s in native_info.get("strings") or []:
        strings_by_addr.setdefault(s["address"], s["value"])
    blob = constants_blob or native_info.get("constants_blob") or {}
    blob_lo = blob.get("address") or 0
    blob_hi = blob_lo + (blob.get("size") or 0)

    def describe(addr):
        if addr in strings_by_addr:
            return "string %r" % strings_by_addr[addr][:120]
        if blob_lo and blob_lo <= addr < blob_hi:
            return "constants blob+0x%x" % (addr - blob_lo)
        if addr in func_names:
            return "function %s" % func_names[addr]
        return None

    def resolve(target):
        for cand in (target, target & ~1):
            if cand in plt:
                return plt[cand]
            if cand in func_names:
                return func_names[cand]
        return None

    out = []
    for func in functions[:_MAX_FUNCTIONS]:
        if func.get("source") == "plt":
            continue
        addr, size = func.get("address", 0), func.get("size", 0) or 0
        if not addr or size <= 0:
            continue
        thumb = family == "arm32" and bool(addr & 1)
        code_addr = addr & ~1
        offset = _addr_to_offset(sections, code_addr)
        if offset is None or offset >= len(data):
            continue
        blob_bytes = data[offset:offset + min(size, _MAX_FUNC_BYTES)]
        if family == "aarch64":
            insns = decode_aarch64(blob_bytes, code_addr)
        else:
            insns = decode_arm32(blob_bytes, code_addr, thumb=thumb)

        events = []

        def add(kind, target, detail):
            if len(events) < _MAX_EVENTS:
                events.append({"kind": kind, "target": target,
                               "detail": detail})

        # Register -> known address (adrp/adr/movw+movt/literal load).
        known = {}
        for insn in insns:
            where = "0x%x" % insn.addr
            m = insn.mnemonic
            ops = insn.operands
            if m in ("adrp", "adr", "movw") and len(ops) == 2:
                known[ops[0]["name"]] = ops[1]["value"]
                desc = describe(ops[1]["value"])
                if desc:
                    add("string_ref", desc, "%s %s" % (where, m))
            elif m == "mov.w" and len(ops) == 2 \
                    and ops[1]["name"] in known:
                known[ops[0]["name"]] = known[ops[1]["name"]]
            elif m == "movt" and len(ops) == 2:
                reg = ops[0]["name"]
                base = known.get(reg, 0)
                known[reg] = ((base & 0xFFFF) if isinstance(base, int)
                              else 0) | (ops[1]["value"] << 16)
            elif m in ("add", "adds") and len(ops) == 3 \
                    and isinstance(known.get(ops[1]["name"]), int):
                value = known[ops[1]["name"]] + ops[2]["value"]
                known[ops[0]["name"]] = value
                desc = describe(value)
                if desc:
                    add("string_ref", desc, "%s add" % where)
            elif m in ("ldr", "ldr.w", "ldrsw") and len(ops) == 2 \
                    and ops[1]["kind"] == "mem":
                mem = ops[1]
                target = mem.get("target")
                if target is None and isinstance(
                        known.get(mem.get("base")), int):
                    target = known[mem["base"]] + mem["disp"]
                if target is not None:
                    desc = describe(target)
                    if desc:
                        add("string_ref", desc, "%s ldr" % where)
                    # GOT/IAT slot load: the loaded value names the
                    # import, which is how the following blr resolves.
                    slot_name = iat.get(target) or plt.get(target)
                    ptr = _read_ptr(data, sections, target, bits)
                    if slot_name:
                        known[ops[0]["name"]] = ("import", slot_name)
                    elif ptr is not None and describe(ptr):
                        add("string_ref", describe(ptr),
                            "%s ldr literal" % where)
                        known[ops[0]["name"]] = ptr
                    elif target is not None and mem.get("base") == "pc":
                        # ARM32 literal pool: absolute address, or a
                        # PC-relative offset in PIC code (the following
                        # add pc, reg makes it absolute).
                        if ptr is not None:
                            signed = ptr - (1 << 32) \
                                if bits == 32 and ptr >> 31 else ptr
                            for cand in (ptr, signed + insn.addr + 8,
                                         signed + insn.addr + 12,
                                         signed + insn.addr + 4):
                                desc2 = describe(cand)
                                if desc2:
                                    known[ops[0]["name"]] = cand
                                    add("string_ref", desc2,
                                        "%s literal pool" % where)
                                    break
                            else:
                                known[ops[0]["name"]] = ptr
            elif m in ("bl", "blx") and ops and ops[0]["kind"] == "imm":
                target = ops[0]["value"]
                name = resolve(target)
                add("call", name or "sub_%x" % (target & ~1),
                    "%s %s" % (where, m))
            elif m in ("blr", "blx") and ops and ops[0]["kind"] == "reg":
                reg = ops[0]["name"]
                value = known.get(reg)
                if isinstance(value, tuple) and value[0] == "import":
                    add("call", value[1], "%s indirect via %s (GOT/IAT)"
                        % (where, reg))
                elif isinstance(value, int) and resolve(value):
                    add("call", resolve(value),
                        "%s indirect via %s" % (where, reg))
                else:
                    add("call", "", "%s indirect via %s (unresolved)"
                        % (where, reg))
            elif m == "bx" and ops and ops[0]["kind"] == "reg" \
                    and ops[0].get("name") != "lr":
                value = known.get(ops[0]["name"])
                if isinstance(value, tuple) and value[0] == "import":
                    add("call", value[1],
                        "%s tail-call via %s (GOT/IAT)"
                        % (where, ops[0]["name"]))
                elif isinstance(value, int) and resolve(value):
                    add("call", resolve(value),
                        "%s tail-call via %s" % (where, ops[0]["name"]))
                else:
                    add("branch", "",
                        "%s bx %s (unresolved)" % (where,
                                                   ops[0]["name"]))
            elif m == "ret" or (m == "bx" and ops
                                and ops[0].get("name") == "lr") or \
                    (m == "pop" and ops and "pc" in
                     (ops[0].get("value") or [])):
                add("return", "", where)
            elif m == "b" or m.startswith("b.") or m.startswith("b") \
                    and m[1:3] in _CC and len(m) <= 5:
                if ops and ops[0]["kind"] == "imm":
                    add("branch", "0x%x" % ops[0]["value"],
                        "%s %s" % (where, m))
            elif m in ("cbz", "cbnz", "tbz", "tbnz"):
                target = ops[-1]["value"]
                add("branch", "0x%x" % target, "%s %s" % (where, m))
        out.append({"name": func.get("name") or "sub_%x" % addr,
                    "address": addr, "events": events,
                    "python_hints": []})
    return {"available": True, "reason": None, "functions": out}
