"""ARM32 (ARM + Thumb-2) backend: machine code -> body IR.

Normalisation (see :mod:`nuitka_decompiler.body_ir`): AAPCS32
``r0..r3`` rename to ``rdi,rsi,rdx,rcx`` (``r0`` is also the return
register), ``r11`` (frame pointer) -> ``rbp``, ``sp`` -> ``rsp``,
``lr`` stays ``lr``, ``r4..r10``/``r12`` keep their names.
Displacements and index scales are doubled so the 32-bit CPython
object layout presents as the 64-bit layout the shared executor
understands; absolute addresses are never scaled.

Address materialisation is tracked linearly (invalidated at branch
targets and on writes/calls): ``movw``/``movt`` pairs, literal-pool
loads followed by ``add rd, pc, rd`` (PIC: the literal is a signed
PC-relative offset, read from the function blob itself when the
pool lies inside it), ``adr``, and ``ldr rd, [pc, rm]`` GOT loads
become proven ``rip_target`` operands -- how module constants, GOT
imports and C strings resolve.

``bl``/``blx`` -> ``call``, ``b``/``b.cond`` -> ``jmp``/``jcc``,
``bx lr`` and ``pop {.., pc}`` -> ``ret``, ``push``/``pop`` register
lists expand to stack-slot stores/loads, conditional data-processing
(ARM cond field, Thumb IT blocks) expands to ``cmovcc`` sequences
for moves and is a named unknown otherwise.  Anything undecoded is
an ``unknown`` IR instruction with its architecture mnemonic --
never guessed.  Pure stdlib; bounded sweep.
"""

from __future__ import annotations

import struct

from .body_ir import IRInsn, imm, mem, reg

__all__ = ["decode_arm32_ir"]

_MAX_INSNS = 200_000
_VREG = ["rdi", "rsi", "rdx", "rcx", "r4", "r5", "r6", "r7",
         "r8", "r9", "r10", "rbp", "r12", "rsp", "lr", "pc"]
_CC = ["e", "ne", "ae", "b", "s", "ns", "vs", "vc",
       "a", "be", "ge", "l", "g", "le", "al", "nv"]
_CC_NAME = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
            "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]
_DP = {0: "and", 1: "eor", 2: "sub", 3: "rsb", 4: "add", 5: "adc",
       6: "sbc", 7: "rsc", 8: "tst", 9: "teq", 10: "cmp", 11: "cmn",
       12: "orr", 13: "mov", 14: "bic", 15: "mvn"}


def _vr(n: int) -> dict:
    return reg(_VREG[n], 32)


def _sign_extend(value: int, bits: int) -> int:
    if value >> (bits - 1):
        value -= 1 << bits
    return value


def _ror(value: int, shift: int) -> int:
    shift &= 31
    value &= 0xFFFFFFFF
    return ((value >> shift) | (value << (32 - shift))) & 0xFFFFFFFF \
        if shift else value


class _Backend:
    def __init__(self, data: bytes, addr: int, thumb: bool):
        self.data = data
        self.addr = addr
        self.thumb = thumb
        self.out: list[IRInsn] = []
        self.known: dict[str, int] = {}        # reg -> absolute addr
        self.known_off: dict[str, int] = {}    # reg -> PC-rel offset
        self.got_load: dict[str, int] = {}     # reg -> GOT slot addr
        self.branch_targets: set[int] = set()
        self.it_conds: list[int] = []          # pending IT conditions

    def emit(self, addr, size, mnemonic, operands=(), arch="",
             unknown=False):
        self.out.append(IRInsn(addr, size, mnemonic, list(operands),
                               unknown, b"", arch or mnemonic))

    def expand(self, addr, size, parts):
        for i, (mnemonic, operands, arch) in enumerate(parts):
            self.emit(addr, size if i == len(parts) - 1 else 0,
                      mnemonic, operands, arch)

    def forget(self, name):
        self.known.pop(name, None)
        self.known_off.pop(name, None)
        self.got_load.pop(name, None)

    def forget_caller_saved(self):
        for name in list(self.known) + list(self.known_off) \
                + list(self.got_load):
            if name not in ("rbp", "r4", "r5", "r6", "r7", "r8",
                            "r9", "r10"):
                self.forget(name)

    def literal_at(self, pool_addr: int):
        """32-bit literal-pool word inside this blob, or None."""
        off = pool_addr - self.addr
        if 0 <= off + 4 <= len(self.data):
            return struct.unpack_from("<i", self.data, off)[0]
        return None

    def mem_op(self, rn: int, disp: int, size_bits: int = 32):
        """Scaled memory operand, resolving a proven base address."""
        base = _VREG[rn]
        if base in self.known and base != "rsp":
            return mem(None, 0, size=size_bits,
                       rip_target=self.known[base] + disp)
        return mem(base, disp * 2, size=size_bits)

    # ---------------------------------------------------------------
    def run(self, max_insns: int):
        if self.thumb:
            self._run_thumb(max_insns)
        else:
            self._run_arm(max_insns)
        return self.out

    def _run_arm(self, max_insns):
        usable = len(self.data) - (len(self.data) % 4)
        words = [struct.unpack_from("<I", self.data, off)[0]
                 for off in range(0, usable, 4)]
        for i, word in enumerate(words):
            if word & 0x0E000000 == 0x0A000000 and word >> 28 != 0xF \
                    and not word & 0x01000000:
                self.branch_targets.add(
                    self.addr + 4 * i + 8
                    + (_sign_extend(word & 0xFFFFFF, 24) << 2))
        for i, word in enumerate(words):
            if len(self.out) >= max_insns:
                break
            addr = self.addr + 4 * i
            if addr in self.branch_targets and i:
                # Callee-saved bases survive merges (see aarch64).
                self.forget_caller_saved()
            self.arm_word(word, addr)

    # -- shared semantic helpers --------------------------------------
    def dp_result(self, addr, size, opcode, rd, rn, operand2,
                  arch, cond=14):
        """Emit a data-processing operation.

        ``operand2`` is ("imm", value) or ("reg", vreg, shift_mn,
        shift_imm) with the shift already folded where possible.
        """
        dst, src = _vr(rd), _vr(rn)
        if opcode in (8, 9, 10, 11):  # tst/teq/cmp/cmn
            if operand2[0] == "imm":
                right = imm(operand2[1])
                parts = []
            elif operand2[2] is None:
                right = operand2[1]
                parts = []
            else:
                parts = [("mov", [reg("scratch0"), operand2[1]], arch),
                         (operand2[2], [reg("scratch0"),
                                        imm(operand2[3])], arch)]
                right = reg("scratch0")
            mn = "test" if opcode == 8 else "cmp"
            parts.append((mn, [src, right], arch))
            self.expand(addr, size, parts)
            return
        if cond != 14 and opcode not in (13,):
            # Conditional non-move: not modelled, named unknown.
            self.forget(dst["name"])
            self.emit(addr, size, "other", [dst],
                      arch + _CC_NAME[cond], unknown=True)
            return
        if opcode in (13, 15):  # mov/mvn
            if operand2[0] == "imm":
                value = operand2[1]
                if opcode == 15:
                    value = (~value) & 0xFFFFFFFF
                self.forget(dst["name"])
                if cond != 14:
                    self.expand(addr, size, [
                        ("cmov" + _CC[cond], [dst, imm(value)], arch)])
                else:
                    self.emit(addr, size, "mov", [dst, imm(value)], arch)
                return
            src2 = operand2[1]
            if operand2[2] is not None:
                self.forget(dst["name"])
                parts = [("mov", [dst, src2], arch),
                         (operand2[2], [dst, imm(operand2[3])], arch)]
                if opcode == 15:
                    parts.append(("not", [dst], arch))
                self.expand(addr, size, parts)
                return
            if cond != 14:
                self.expand(addr, size, [
                    ("cmov" + _CC[cond], [dst, src2], arch)])
                self.forget(dst["name"])
                return
            self.emit(addr, size, "mov", [dst, src2], arch)
            self.forget(dst["name"])
            if src2["name"] in self.known:
                self.known[dst["name"]] = self.known[src2["name"]]
            if src2["name"] in self.known_off:
                self.known_off[dst["name"]] = \
                    self.known_off[src2["name"]]
            if src2["name"] in self.got_load:
                self.got_load[dst["name"]] = self.got_load[src2["name"]]
            if opcode == 15:
                self.emit(addr, 0, "not", [dst], arch)
                self.forget(dst["name"])
            return
        # add/sub/and/orr/eor/bic (+ adc/sbc/rsb approximated named)
        mn = {0: "and", 1: "xor", 2: "sub", 4: "add", 12: "or",
              14: "and"}.get(opcode)
        if mn is None:
            self.forget(dst["name"])
            self.emit(addr, size, "other", [dst], arch, unknown=True)
            return
        # add rd, pc, rm with a proven PC-relative offset in rm:
        # address materialisation.
        if opcode == 4 and rn == 15 and operand2[0] == "reg" \
                and operand2[2] is None \
                and operand2[1]["name"] in self.known_off:
            pc = addr + (8 if not self.thumb else 4)
            target = pc + self.known_off[operand2[1]["name"]]
            self.known[dst["name"]] = target
            self.known_off.pop(dst["name"], None)
            self.got_load.pop(dst["name"], None)
            self.emit(addr, size, "lea",
                      [dst, mem(None, 0, rip_target=target)], arch)
            return
        if opcode == 4 and operand2[0] == "imm" \
                and src["name"] in self.known:
            target = self.known[src["name"]] + operand2[1]
            self.known[dst["name"]] = target
            self.got_load.pop(dst["name"], None)
            self.emit(addr, size, "lea",
                      [dst, mem(None, 0, rip_target=target)], arch)
            return
        if opcode == 4 and operand2[0] == "imm" and rn == 13 \
                and rd != 13:
            # add rd, sp, #imm: address of a stack slot.
            self.forget(dst["name"])
            self.emit(addr, size, "lea",
                      [dst, mem("rsp", operand2[1] * 2)], arch)
            return
        if opcode in (2, 4) and rn == 13 and rd == 13 \
                and operand2[0] == "imm":
            # Stack adjustment: virtual slots are 8 bytes.
            self.emit(addr, size, mn, [reg("rsp"),
                                       imm(operand2[1] * 2)], arch)
            return
        if dst["name"] == "rbp" and opcode == 4 and rn == 13 \
                and operand2[0] == "imm":
            self.emit(addr, size, "lea",
                      [dst, mem("rsp", operand2[1] * 2)], arch)
            self.forget(dst["name"])
            return
        self.forget(dst["name"])
        if operand2[0] == "imm":
            right = imm(operand2[1])
            if dst["name"] == src["name"]:
                self.emit(addr, size, mn, [dst, right], arch)
            else:
                self.expand(addr, size, [("mov", [dst, src], arch),
                                         (mn, [dst, right], arch)])
            return
        src2 = operand2[1]
        if operand2[2] is None and opcode == 4 \
                and src["name"] != "pc":
            # add rd, rn, rm, lsl-less == lea rd, [rn + rm*2]
            # (index scale doubled for the virtual layout).
            self.emit(addr, size, "lea",
                      [dst, mem(src["name"], 0, index=src2["name"],
                                scale=2)], arch)
            return
        parts = [("mov", [dst, src], arch)]
        if operand2[2] is not None:
            parts.append(("mov", [reg("scratch0"), src2], arch))
            parts.append((operand2[2],
                          [reg("scratch0"), imm(operand2[3])], arch))
            src2 = reg("scratch0")
        parts.append((mn, [dst, src2], arch))
        self.expand(addr, size, parts)

    def load_store(self, addr, size, is_load, rd, operand, arch,
                   sign_extend=False, byte=False, half=False):
        vreg = _vr(rd)
        if is_load:
            mn = "movsx" if sign_extend else \
                ("movzx" if byte or half else "mov")
            self.emit(addr, size, mn, [vreg, operand], arch)
            self.forget(vreg["name"])
            if operand.get("rip_target") is not None:
                self.got_load[vreg["name"]] = operand["rip_target"]
        else:
            self.emit(addr, size, "mov", [operand, vreg], arch)

    def push_pop(self, addr, size, regs_list, is_push, arch):
        parts = []
        if is_push:
            total = 4 * len(regs_list)
            parts.append(("sub", [reg("rsp"), imm(total * 2)], arch))
            for i, r in enumerate(regs_list):
                parts.append(("mov",
                              [mem("rsp", i * 8), _vr(r)], arch))
        else:
            for i, r in enumerate(regs_list):
                if r == 15:
                    continue
                parts.append(("mov", [_vr(r), mem("rsp", i * 8)], arch))
                self.forget(_VREG[r])
            parts.append(("add", [reg("rsp"),
                                  imm(4 * len(regs_list) * 2)], arch))
            if 15 in regs_list:
                parts.append(("ret", [], arch))
        if parts:
            self.expand(addr, size, parts)
        else:
            self.emit(addr, size, "nop", [], arch)

    # -- ARM state ------------------------------------------------------
    def arm_word(self, word: int, addr: int):
        cond = word >> 28
        if cond == 0xF:
            # BLX immediate / unconditional space.
            if word & 0x0E000000 == 0x0A000000:
                target = addr + 8 + (_sign_extend(word & 0xFFFFFF, 24)
                                     << 2) + (2 if word & 0x01000000
                                              else 0)
                self.emit(addr, 4, "call", [imm(target | 1)], "blx")
                self.forget_caller_saved()
                return
            self.emit(addr, 4, "other", [_vr(word & 0xF)],
                      "arm:%08x" % word, unknown=True)
            return
        suffix = "" if cond == 14 else _CC_NAME[cond]
        # B / BL
        if word & 0x0E000000 == 0x0A000000:
            target = addr + 8 + (_sign_extend(word & 0xFFFFFF, 24) << 2)
            if word & 0x01000000:
                if cond != 14:
                    self.emit(addr, 4, "other", [], "bl" + suffix,
                              unknown=True)
                    return
                self.emit(addr, 4, "call", [imm(target)], "bl")
                self.forget_caller_saved()
            elif cond == 14:
                self.emit(addr, 4, "jmp", [imm(target)], "b")
            else:
                self.emit(addr, 4, "j" + _CC[cond], [imm(target)],
                          "b" + suffix)
            return
        # BX / BLX register
        if word & 0x0FFFFFF0 in (0x012FFF10, 0x012FFF30):
            rm = word & 0xF
            arch = "blx" if word & 0x0FFFFFF0 == 0x012FFF30 else "bx"
            if arch == "blx":
                self.emit(addr, 4, "call", [_vr(rm)], arch)
                self.forget_caller_saved()
            elif rm == 14:
                self.emit(addr, 4, "ret", [], arch)
            elif _VREG[rm] in self.got_load:
                slot = self.got_load[_VREG[rm]]
                self.expand(addr, 4, [
                    ("call", [mem(None, 0, rip_target=slot)], arch),
                    ("ret", [], arch)])
            else:
                self.emit(addr, 4, "jmp", [_vr(rm)], arch)
            return
        # MOVW / MOVT
        if word & 0x0FF00000 in (0x03000000, 0x03400000):
            value = ((word >> 4) & 0xF000) | (word & 0xFFF)
            rd = (word >> 12) & 0xF
            dst = _vr(rd)
            if word & 0x00400000:  # movt
                base = self.known.get(dst["name"], 0)
                full = (base & 0xFFFF) | (value << 16)
                self.known[dst["name"]] = full
                self.emit(addr, 4, "mov", [dst, imm(full)], "movt")
            else:
                self.known[dst["name"]] = value
                self.known_off.pop(dst["name"], None)
                self.got_load.pop(dst["name"], None)
                self.emit(addr, 4, "mov", [dst, imm(value)], "movw")
            return
        # PUSH / POP (STMDB sp! / LDMIA sp!)
        if word & 0x0FFF0000 in (0x092D0000, 0x08BD0000):
            regs_list = [i for i in range(16) if word >> i & 1]
            self.push_pop(addr, 4, regs_list,
                          word & 0x0FFF0000 == 0x092D0000,
                          "push" if word & 0x0FFF0000 == 0x092D0000
                          else "pop")
            return
        # LDM / STM (IA/IB/DA/DB, optional writeback): how
        # python_pars pairs and struct fields move in compiled code.
        if word & 0x0E000000 == 0x08000000:
            rn = (word >> 16) & 0xF
            regs_list = [i for i in range(16) if word >> i & 1]
            is_load = bool(word & 0x00100000)
            writeback = bool(word & 0x00200000)
            pre = bool(word & 0x01000000)
            up = bool(word & 0x00800000)
            arch = ("ldm" if is_load else "stm") + \
                ("i" if up else "d") + ("b" if pre else "a")
            if cond != 14 or not regs_list or 15 in regs_list:
                self.emit(addr, 4, "other", [_vr(rn)], arch,
                          unknown=True)
                return
            n = len(regs_list)
            if up:
                start = 4 if pre else 0
            else:
                start = -4 * n if pre else -4 * (n - 1)
            parts = []
            for i, r in enumerate(regs_list):
                disp = start + 4 * i
                operand = self.mem_op(rn, disp)
                if is_load:
                    parts.append(("mov", [_vr(r), operand], arch))
                    self.forget(_VREG[r])
                    if operand.get("rip_target") is not None:
                        self.got_load[_VREG[r]] = \
                            operand["rip_target"]
                else:
                    parts.append(("mov", [operand, _vr(r)], arch))
            if writeback and rn not in regs_list:
                delta = 4 * n * (1 if up else -1)
                parts.append(("add" if delta > 0 else "sub",
                              [_vr(rn), imm(abs(delta) * 2)], arch))
                self.forget(_VREG[rn])
            self.expand(addr, 4, parts)
            return
        # Multiply MUL/MLA/MLS, SMLAL etc.
        if word & 0x0FC000F0 == 0x00000090:
            rd, rn, rm = (word >> 16) & 0xF, (word >> 12) & 0xF, \
                word & 0xF
            rs = (word >> 8) & 0xF
            dst = _vr(rd)
            self.forget(dst["name"])
            parts = [("mov", [dst, _vr(rm)], "mul"),
                     ("imul", [dst, _vr(rs)], "mul")]
            if word & 0x00200000:
                parts.append(("add", [dst, _vr(rn)], "mla"))
            self.expand(addr, 4, parts)
            return
        # Extra load/store: LDRH/STRH/LDRSB/LDRSH and LDRD/STRD
        # (python_pars pairs load with LDRD in compiled code).
        if word & 0x0E000090 == 0x00000090 \
                and (word >> 5) & 3:
            is_load = bool(word & 0x00100000)
            up = bool(word & 0x00800000)
            pre = bool(word & 0x01000000)
            writeback = bool(word & 0x00200000)
            rn, rd = (word >> 16) & 0xF, (word >> 12) & 0xF
            kind = (word >> 5) & 3
            double = not is_load and kind in (2, 3)
            arch = ("ldrd" if kind == 2 else "strd") if double else \
                ("ldr" if is_load else "str") + \
                {1: "h", 2: "sb", 3: "sh"}.get(kind, "h")
            if cond != 14:
                self.forget(_VREG[rd])
                self.emit(addr, 4, "other", [_vr(rd)],
                          arch + _CC_NAME[cond], unknown=True)
                return
            if word & 0x00400000:  # immediate offset
                disp = (((word >> 8) & 0xF) << 4) | (word & 0xF)
                if not up:
                    disp = -disp
                eff = disp if pre else 0
                operands = [self.mem_op(rn, eff + 4 * i)
                            for i in range(2 if double else 1)]
            else:  # register offset
                rm = word & 0xF
                disp = 0
                operands = [mem(_VREG[rn], 8 * i, index=_VREG[rm],
                                scale=2)
                            for i in range(2 if double else 1)]
            parts = []
            if double:
                for i, operand in enumerate(operands):
                    r = rd + i
                    if kind == 2:  # ldrd
                        parts.append(("mov", [_vr(r), operand], arch))
                        self.forget(_VREG[r])
                    else:          # strd
                        parts.append(("mov", [operand, _vr(r)], arch))
            elif is_load:
                mn = "movsx" if kind in (2, 3) else "movzx"
                parts.append((mn, [_vr(rd), operands[0]], arch))
                self.forget(_VREG[rd])
            else:
                parts.append(("mov", [operands[0], _vr(rd)], arch))
            if (writeback or not pre) and disp:
                base = _vr(rn)
                if base["name"] == "rsp":
                    parts.append(("sub" if disp < 0 else "add",
                                  [reg("rsp"), imm(abs(disp) * 2)],
                                  arch))
                else:
                    parts.append(("add", [base, imm(disp * 2)], arch))
                    self.forget(base["name"])
            self.expand(addr, 4, parts)
            return
        # Data processing immediate / register
        if word & 0x0E000000 in (0x02000000, 0x00000000):
            opcode = (word >> 21) & 0xF
            rn, rd = (word >> 16) & 0xF, (word >> 12) & 0xF
            arch = _DP[opcode] + suffix
            if word & 0x02000000:
                rot = ((word >> 8) & 0xF) * 2
                operand2 = ("imm", _ror(word & 0xFF, rot))
            else:
                rm = word & 0xF
                shift_type = (word >> 5) & 3
                if word & 0x10:  # register shift: not modelled
                    self.forget(_VREG[rd])
                    self.emit(addr, 4, "other", [_vr(rd)],
                              arch + "-regshift", unknown=True)
                    return
                shift = (word >> 7) & 0x1F
                mn = {0: "shl", 1: "shr", 2: "sar", 3: "shr"}[shift_type]
                operand2 = ("reg", _vr(rm),
                            mn if shift else None, shift)
            self.dp_result(addr, 4, opcode, rd, rn, operand2, arch,
                           cond)
            return
        # LDR/STR immediate or register offset
        if word & 0x0C000000 == 0x04000000:
            self._arm_ldst(word, addr, cond)
            return
        # CLZ / REV / extend (UXTB/SXTB/...)
        if word & 0x0FFF0FF0 == 0x016F0F10 or \
                word & 0x0FF000F0 in (0x06A00070, 0x06B00070,
                                      0x06E00070, 0x06F00070,
                                      0x06800070, 0x06900070,
                                      0x06C00070, 0x06D00070):
            rd = (word >> 12) & 0xF
            rm = word & 0xF
            sign = bool(word & 0x00400000)
            arch = "sxt" if sign else "uxt"
            self.forget(_VREG[rd])
            self.emit(addr, 4, "movsx" if sign else "movzx",
                      [_vr(rd), _vr(rm)], arch)
            return
        if word == 0xE320F000 or word & 0x0FFFFFFF == 0x0320F000:
            self.emit(addr, 4, "nop", [], "nop")
            return
        self.emit(addr, 4, "other", [_vr(word & 0xF)],
                  "arm:%08x" % word, unknown=True)
        self.forget(_VREG[word & 0xF])

    def _arm_ldst(self, word, addr, cond):
        is_load = bool(word & 0x00100000)
        byte = bool(word & 0x00400000)
        up = bool(word & 0x00800000)
        pre = bool(word & 0x01000000)
        writeback = bool(word & 0x00200000)
        rn, rd = (word >> 16) & 0xF, (word >> 12) & 0xF
        arch = ("ldr" if is_load else "str") + ("b" if byte else "")
        if cond != 14:
            self.forget(_VREG[rd])
            self.emit(addr, 4, "other", [_vr(rd)],
                      arch + _CC_NAME[cond], unknown=True)
            return
        if word & 0x02000000:  # register offset
            rm = word & 0xF
            shift_type = (word >> 5) & 3
            shift = (word >> 7) & 0x1F
            if rn == 15 and _VREG[rm] in self.known_off and not shift:
                # ldr rd, [pc, rm]: GOT slot load.
                target = addr + 8 + self.known_off[_VREG[rm]]
                operand = mem(None, 0, size=32, rip_target=target)
                self.load_store(addr, 4, is_load, rd, operand, arch,
                                byte=byte)
                return
            scale = (1 << shift) * 2 if shift_type == 0 else 2
            operand = mem(_VREG[rn], 0, index=_VREG[rm], scale=scale,
                          size=8 if byte else 32)
            self.load_store(addr, 4, is_load, rd, operand, arch,
                            byte=byte)
            return
        disp = word & 0xFFF
        if not up:
            disp = -disp
        if rn == 15 and pre:
            pool = addr + 8 + disp
            value = self.literal_at(pool)
            vreg = _vr(rd)
            if is_load and value is not None:
                # Literal: signed PC-relative offset (PIC) -- record
                # it; the following add pc materialises the address.
                # Also emit the raw value so a direct use is an int.
                self.forget(vreg["name"])
                self.known_off[vreg["name"]] = value
                self.emit(addr, 4, "mov", [vreg, imm(value)],
                          "ldr-literal")
                return
            operand = mem(None, 0, size=8 if byte else 32,
                          rip_target=pool)
            self.load_store(addr, 4, is_load, rd, operand, arch,
                            byte=byte)
            return
        eff = disp if pre else 0
        operand = self.mem_op(rn, eff, 8 if byte else 32)
        parts = []
        if is_load:
            mn = "movzx" if byte else "mov"
            parts.append((mn, [_vr(rd), operand], arch))
            self.forget(_VREG[rd])
            if operand.get("rip_target") is not None:
                self.got_load[_VREG[rd]] = operand["rip_target"]
        else:
            parts.append(("mov", [operand, _vr(rd)], arch))
        if writeback or not pre:
            base = _vr(rn)
            if base["name"] == "rsp":
                parts.append(("sub" if disp < 0 else "add",
                              [reg("rsp"), imm(abs(disp) * 2)], arch))
            else:
                parts.append(("add", [base, imm(disp)], arch))
                self.forget(base["name"])
        self.expand(addr, 4, parts)

    # -- Thumb ----------------------------------------------------------
    def _run_thumb(self, max_insns):
        # First pass over halfwords for branch targets is skipped:
        # address tracking invalidation happens on calls/writes, and
        # Thumb literal loads re-materialise per use in compiled code.
        off = 0
        data = self.data
        while off + 2 <= len(data) and len(self.out) < max_insns:
            hw = struct.unpack_from("<H", data, off)[0]
            addr = self.addr + off
            size = self.thumb_insn(hw, data, off, addr)
            off += size

    def thumb_insn(self, hw, data, off, addr):
        cond = self.it_conds.pop(0) if self.it_conds else 14
        # Thumb-2 32-bit
        if hw & 0xE000 == 0xE000 and hw & 0x1800:
            if off + 4 > len(data):
                self.emit(addr, 2, "other", [], "thumb-truncated",
                          unknown=True)
                return 2
            hw2 = struct.unpack_from("<H", data, off + 2)[0]
            self.thumb32(hw, hw2, addr, cond)
            return 4
        # 16-bit forms
        if hw & 0xF000 == 0xD000 and (hw >> 8) & 0xF < 0xE:
            target = addr + 4 + (_sign_extend(hw & 0xFF, 8) << 1)
            self.emit(addr, 2, "j" + _CC[(hw >> 8) & 0xF],
                      [imm(target)], "b" + _CC_NAME[(hw >> 8) & 0xF])
        elif hw & 0xF800 == 0xE000:
            target = addr + 4 + (_sign_extend(hw & 0x7FF, 11) << 1)
            self.emit(addr, 2, "jmp", [imm(target)], "b")
        elif hw & 0xFF00 == 0x4700:
            rm = (hw >> 3) & 0xF
            if rm == 14:
                self.emit(addr, 2, "ret", [], "bx")
            elif _VREG[rm] in self.got_load:
                slot = self.got_load[_VREG[rm]]
                self.expand(addr, 2, [
                    ("call", [mem(None, 0, rip_target=slot)], "bx"),
                    ("ret", [], "bx")])
            else:
                self.emit(addr, 2, "jmp", [_vr(rm)], "bx")
        elif hw & 0xFF00 == 0x4780:
            self.emit(addr, 2, "call", [_vr((hw >> 3) & 0xF)], "blx")
            self.forget_caller_saved()
        elif hw & 0xF800 == 0x4800:  # LDR literal
            rt = (hw >> 8) & 7
            pool = ((addr + 4) & ~3) + (hw & 0xFF) * 4
            value = self.literal_at(pool)
            vreg = _vr(rt)
            self.forget(vreg["name"])
            if value is not None:
                self.known_off[vreg["name"]] = value
                self.emit(addr, 2, "mov", [vreg, imm(value)],
                          "ldr-literal")
            else:
                self.emit(addr, 2, "mov",
                          [vreg, mem(None, 0, size=32,
                                     rip_target=pool)], "ldr")
                self.got_load[vreg["name"]] = pool
        elif hw & 0xF800 == 0x2000:
            rd = (hw >> 8) & 7
            self.forget(_VREG[rd])
            self.emit(addr, 2, "mov", [_vr(rd), imm(hw & 0xFF)], "movs")
        elif hw & 0xF800 in (0x3000, 0x3800):
            rd = (hw >> 8) & 7
            mn = "add" if hw & 0xF800 == 0x3000 else "sub"
            self.forget(_VREG[rd])
            self.emit(addr, 2, mn, [_vr(rd), imm(hw & 0xFF)], mn + "s")
        elif hw & 0xF800 == 0x2800:
            self.emit(addr, 2, "cmp",
                      [_vr((hw >> 8) & 7), imm(hw & 0xFF)], "cmp")
        elif hw & 0xFE00 == 0xB400:
            regs_list = [i for i in range(8) if hw >> i & 1]
            if hw & 0x0100:
                regs_list.append(14)
            self.push_pop(addr, 2, regs_list, True, "push")
        elif hw & 0xFE00 == 0xBC00:
            regs_list = [i for i in range(8) if hw >> i & 1]
            if hw & 0x0100:
                regs_list.append(15)
            self.push_pop(addr, 2, regs_list, False, "pop")
        elif hw & 0xFF00 == 0x4600:  # MOV register (high regs)
            rd = ((hw >> 4) & 8) | (hw & 7)
            rm = (hw >> 3) & 0xF
            self.dp_result(addr, 2, 13, rd, 0,
                           ("reg", _vr(rm), None, 0), "mov", cond)
        elif hw & 0xFF00 == 0x4400:  # ADD register
            rd = ((hw >> 4) & 8) | (hw & 7)
            rm = (hw >> 3) & 0xF
            if rm == 15 and _VREG[rd] in self.known_off:
                target = ((addr + 4) & ~3) + self.known_off[_VREG[rd]]
                self.known[_VREG[rd]] = target
                self.known_off.pop(_VREG[rd], None)
                self.emit(addr, 2, "lea",
                          [_vr(rd), mem(None, 0, rip_target=target)],
                          "add-pc")
            else:
                self.dp_result(addr, 2, 4, rd, rd,
                               ("reg", _vr(rm), None, 0), "add", cond)
        elif hw & 0xFF00 == 0xB000:  # ADD/SUB sp imm
            mn = "sub" if hw & 0x0080 else "add"
            self.emit(addr, 2, mn,
                      [reg("rsp"), imm((hw & 0x7F) * 4 * 2)], mn)
        elif hw & 0xF000 == 0x9000:  # STR/LDR sp-relative
            rt = (hw >> 8) & 7
            operand = mem("rsp", (hw & 0xFF) * 4 * 2, size=32)
            self.load_store(addr, 2, bool(hw & 0x0800), rt, operand,
                            "ldr" if hw & 0x0800 else "str")
        elif hw & 0xF000 == 0x6000:  # STR/LDR imm offset
            rt, rn = hw & 7, (hw >> 3) & 7
            operand = self.mem_op(rn, ((hw >> 6) & 0x1F) * 4, 32)
            self.load_store(addr, 2, bool(hw & 0x0800), rt, operand,
                            "ldr" if hw & 0x0800 else "str")
        elif hw & 0xF000 in (0x7000, 0x8000):  # STRB/LDRB, STRH/LDRH
            rt, rn = hw & 7, (hw >> 3) & 7
            half = hw & 0xF000 == 0x8000
            disp = ((hw >> 6) & 0x1F) * (2 if half else 1)
            operand = self.mem_op(rn, disp, 16 if half else 8)
            self.load_store(addr, 2, bool(hw & 0x0800), rt, operand,
                            ("ldr" if hw & 0x0800 else "str")
                            + ("h" if half else "b"),
                            byte=not half, half=half)
        elif hw & 0xF000 == 0xA000:  # ADR / ADD sp
            rd = (hw >> 8) & 7
            if hw & 0x0800:
                self.forget(_VREG[rd])
                self.emit(addr, 2, "lea",
                          [_vr(rd), mem("rsp", (hw & 0xFF) * 4 * 2)],
                          "add-sp")
            else:
                target = ((addr + 4) & ~3) + (hw & 0xFF) * 4
                self.known[_VREG[rd]] = target
                self.emit(addr, 2, "lea",
                          [_vr(rd), mem(None, 0, rip_target=target)],
                          "adr")
        elif hw & 0xFC00 == 0x1C00:  # ADD/SUB reg/imm3
            rd, rn = hw & 7, (hw >> 3) & 7
            opcode = 2 if hw & 0x0200 else 4
            if hw & 0x0400:
                operand2 = ("imm", (hw >> 6) & 7)
            else:
                operand2 = ("reg", _vr((hw >> 6) & 7), None, 0)
            self.dp_result(addr, 2, opcode, rd, rn, operand2,
                           "sub" if opcode == 2 else "add", cond)
        elif hw & 0xE000 == 0x0000:  # shift imm / mov reg
            rd, rm = hw & 7, (hw >> 3) & 7
            shift = (hw >> 6) & 0x1F
            kind = (hw >> 11) & 3
            if kind == 0 and shift == 0:
                self.dp_result(addr, 2, 13, rd, 0,
                               ("reg", _vr(rm), None, 0), "mov", cond)
            else:
                mn = {0: "shl", 1: "shr", 2: "sar"}.get(kind)
                self.forget(_VREG[rd])
                if mn:
                    self.expand(addr, 2, [
                        ("mov", [_vr(rd), _vr(rm)], mn),
                        (mn, [_vr(rd), imm(shift)], mn)])
                else:
                    self.emit(addr, 2, "other", [_vr(rd)], "shift",
                              unknown=True)
        elif hw & 0xFC00 == 0x4000:  # data-processing reg
            opcode_map = {0: 0, 1: 1, 2: None, 3: None, 4: None,
                          5: 5, 6: 6, 7: None, 8: 8, 9: 2, 10: 10,
                          11: 11, 12: 12, 13: None, 14: 14, 15: 15}
            op = (hw >> 6) & 0xF
            rd, rm = hw & 7, (hw >> 3) & 7
            if op == 13:  # mul
                self.forget(_VREG[rd])
                self.emit(addr, 2, "imul", [_vr(rd), _vr(rm)], "mul")
            elif opcode_map.get(op) is not None:
                self.dp_result(addr, 2, opcode_map[op], rd, rd,
                               ("reg", _vr(rm), None, 0),
                               _DP[opcode_map[op]], cond)
            else:
                self.forget(_VREG[rd])
                self.emit(addr, 2, "other", [_vr(rd)], "dp-reg",
                          unknown=True)
        elif hw & 0xFF00 == 0xBF00:  # IT / hints
            if hw & 0x0F:
                firstcond = (hw >> 4) & 0xF
                mask = hw & 0xF
                # IT pattern: trailing zeros of mask = extra insns.
                count = 0
                m = mask
                while m and not m & 1:
                    count += 1
                    m >>= 1
                conds = [firstcond]
                for i in range(count):
                    bit = (mask >> (4 - count + i)) & 1 if count else 0
                    conds.append(firstcond if bit == (firstcond & 1)
                                 else firstcond ^ 1)
                self.it_conds = conds
                self.emit(addr, 2, "nop", [], "it")
            else:
                self.emit(addr, 2, "nop", [], "hint")
        elif hw & 0xFF00 in (0xB200, 0xB240, 0xB280, 0xB2C0):
            # SXTH/SXTB/UXTH/UXTB
            rd, rm = hw & 7, (hw >> 3) & 7
            sign = not hw & 0x0080
            self.forget(_VREG[rd])
            self.emit(addr, 2, "movsx" if sign else "movzx",
                      [_vr(rd), _vr(rm)], "extend")
        elif hw & 0xFFC0 in (0xBA00, 0xBA40, 0xBAC0):
            rd, rm = hw & 7, (hw >> 3) & 7
            self.forget(_VREG[rd])
            self.emit(addr, 2, "other", [_vr(rd)], "rev", unknown=True)
        elif hw & 0xF000 == 0xC000:  # LDMIA/STMIA
            rn = (hw >> 8) & 7
            regs_list = [i for i in range(8) if hw >> i & 1]
            if rn == 13:
                self.push_pop(addr, 2, regs_list,
                              not bool(hw & 0x0800),
                              "stmia" if not hw & 0x0800 else "ldmia")
            else:
                self.emit(addr, 2, "other", [_vr(rn)], "ldm/stm",
                          unknown=True)
        else:
            self.emit(addr, 2, "other", [_vr(hw & 7)],
                      "thumb:%04x" % hw, unknown=True)
            self.forget(_VREG[hw & 7])
        return 2

    def thumb32(self, hw, hw2, addr, cond):
        word = (hw << 16) | hw2
        # BL / B.W / BLX immediate
        if hw & 0xF800 == 0xF000 and hw2 & 0xD000 in (0xD000, 0x9000,
                                                      0xC000):
            s = (hw >> 10) & 1
            imm10 = hw & 0x3FF
            j1, j2 = (hw2 >> 13) & 1, (hw2 >> 11) & 1
            if hw2 & 0xD000 == 0x9000 and not hw & 0x0400:
                # B.W conditional (T3)
                c = (hw >> 6) & 0xF
                imm = (s << 20) | (j2 << 19) | (j1 << 18) | \
                    ((hw & 0x3F) << 12) | ((hw2 & 0x7FF) << 1)
                target = addr + 4 + _sign_extend(imm, 21)
                self.emit(addr, 4, "j" + _CC[c], [imm(target)],
                          "b" + _CC_NAME[c] + ".w")
                return
            i1, i2 = 1 - (j1 ^ s), 1 - (j2 ^ s)
            imm = (s << 24) | (i1 << 23) | (i2 << 22) | \
                (imm10 << 12) | ((hw2 & 0x7FF) << 1)
            target = addr + 4 + _sign_extend(imm, 25)
            if hw2 & 0xD000 == 0xD000:
                self.emit(addr, 4, "call", [imm(target)], "bl")
                self.forget_caller_saved()
            elif hw2 & 0xD000 == 0xC000:
                self.emit(addr, 4, "call", [imm(target & ~3)], "blx")
                self.forget_caller_saved()
            else:
                self.emit(addr, 4, "jmp", [imm(target)], "b.w")
            return
        # MOVW / MOVT
        if hw & 0xFBF0 in (0xF240, 0xF2C0):
            value = ((hw & 0x0400) << 1) | ((hw & 0x000F) << 12) | \
                ((hw2 & 0x7000) >> 4) | (hw2 & 0x00FF)
            rd = (hw2 >> 8) & 0xF
            dst = _vr(rd)
            if hw & 0xFBF0 == 0xF2C0:
                base = self.known.get(dst["name"], 0)
                full = (base & 0xFFFF) | (value << 16)
                self.known[dst["name"]] = full
                self.emit(addr, 4, "mov", [dst, imm(full)], "movt")
            else:
                self.known[dst["name"]] = value
                self.known_off.pop(dst["name"], None)
                self.emit(addr, 4, "mov", [dst, imm(value)], "movw")
            return
        # PUSH.W / POP.W
        if hw in (0xE92D, 0xE8BD):
            regs_list = [i for i in range(16) if hw2 >> i & 1]
            self.push_pop(addr, 4, regs_list, hw == 0xE92D,
                          "push" if hw == 0xE92D else "pop")
            return
        # LDR.W literal
        if hw & 0xFF7F == 0xF85F:
            rt = (hw2 >> 12) & 0xF
            disp = hw2 & 0xFFF
            if not hw & 0x0080:
                disp = -disp
            pool = ((addr + 4) & ~3) + disp
            value = self.literal_at(pool)
            vreg = _vr(rt)
            self.forget(vreg["name"])
            if value is not None:
                self.known_off[vreg["name"]] = value
                self.emit(addr, 4, "mov", [vreg, imm(value)],
                          "ldr-literal")
            else:
                self.emit(addr, 4, "mov",
                          [vreg, mem(None, 0, size=32,
                                     rip_target=pool)], "ldr.w")
                self.got_load[vreg["name"]] = pool
            return
        # LDR.W/STR.W immediate (incl. negative / pre/post via hw2 top)
        if hw & 0xFFF0 in (0xF8D0, 0xF8C0, 0xF890, 0xF880,
                           0xF8B0, 0xF8A0):
            rn = hw & 0xF
            rt = (hw2 >> 12) & 0xF
            is_load = bool(hw & 0x0010)
            byte = hw & 0xFFF0 in (0xF890, 0xF880)
            half = hw & 0xFFF0 in (0xF8B0, 0xF8A0)
            if hw2 & 0x0F00 == 0x0F00 or hw2 & 0x0800:
                disp = hw2 & 0xFFF
                operand = self.mem_op(rn, disp, 32)
                self.load_store(addr, 4, is_load, rt, operand,
                                "ldr.w" if is_load else "str.w",
                                byte=byte, half=half)
            else:
                disp = hw2 & 0xFF
                if not hw2 & 0x0200:
                    disp = -disp
                pre = bool(hw2 & 0x0400)
                writeback = bool(hw2 & 0x0100)
                operand = self.mem_op(rn, disp if pre else 0, 32)
                self.load_store(addr, 4, is_load, rt, operand,
                                "ldr.w" if is_load else "str.w",
                                byte=byte, half=half)
                if writeback or not pre:
                    base = _vr(rn)
                    self.emit(addr, 0, "add", [base, imm(disp)],
                              "writeback")
                    self.forget(base["name"])
            return
        # LDRD/STRD immediate
        if hw & 0xFE40 == 0xE840:
            rn = hw & 0xF
            rt, rt2 = (hw2 >> 12) & 0xF, (hw2 >> 8) & 0xF
            disp = (hw2 & 0xFF) * 4
            if not hw & 0x0080:
                disp = -disp
            is_load = bool(hw & 0x0010)
            parts = []
            for i, r in enumerate((rt, rt2)):
                operand = self.mem_op(rn, disp + i * 4, 32)
                if is_load:
                    parts.append(("mov", [_vr(r), operand], "ldrd"))
                    self.forget(_VREG[r])
                else:
                    parts.append(("mov", [operand, _vr(r)], "strd"))
            self.expand(addr, 4, parts)
            return
        # Data-processing modified immediate (ADDW/SUBW/MOVW handled,
        # ADD/SUB/CMP/MOV/AND/ORR/EOR with imm12/imm8-rotated)
        if hw & 0xF800 == 0xF000 or hw & 0xFA00 == 0xF000:
            pass  # fall through to generic handling below
        if hw & 0xFBF0 in (0xF100, 0xF110, 0xF1A0, 0xF1B0,
                           0xF000, 0xF040, 0xF020, 0xF060,
                           0xF080, 0xF0C0, 0xF0A0, 0xF0E0):
            self._thumb_dp_imm(hw, hw2, addr, cond)
            return
        # Data-processing register (Thumb-2): ADD/SUB/AND/ORR/EOR/
        # MOV/CMP with shifted register, MUL, SDIV/UDIV, extends.
        if hw & 0xFE00 == 0xEA00 or hw & 0xFF00 in (0xFB00, 0xFA00):
            self._thumb_dp_reg(hw, hw2, addr, cond)
            return
        # BFI/BFC/UBFX/SBFX and friends: named unknown.
        self.emit(addr, 4, "other", [_vr((hw2 >> 8) & 0xF)],
                  "thumb32:%08x" % word, unknown=True)
        self.forget(_VREG[(hw2 >> 8) & 0xF])

    def _thumb_dp_imm(self, hw, hw2, addr, cond):
        # ADDW/SUBW/CMPW/MOVW imm12 forms (hw & 0xFBF0)
        if hw & 0xFBF0 in (0xF100, 0xF110, 0xF1A0, 0xF1B0):
            value = ((hw & 0x0400) << 1) | ((hw2 & 0x7000) >> 4) | \
                (hw2 & 0x00FF)
            rn, rd = hw & 0xF, (hw2 >> 8) & 0xF
            base = hw & 0xFBF0
            opcode = {0xF100: 4, 0xF110: 4, 0xF1A0: 2,
                      0xF1B0: 10}[base]
            self.dp_result(addr, 4, opcode, rd, rn, ("imm", value),
                           _DP[opcode] + "w", cond)
            return
        # Modified immediate: opcode in hw bits 9-5 area.
        opc = (hw >> 5) & 0x1F
        opcode = {0x00: 0, 0x02: 1, 0x04: 12, 0x08: 2, 0x0A: 4,
                  0x0D: 10, 0x0E: 13}.get(opc & 0x1E)
        rn, rd = hw & 0xF, (hw2 >> 8) & 0xF
        if opcode is None:
            self.forget(_VREG[rd])
            self.emit(addr, 4, "other", [_vr(rd)], "dp-imm",
                      unknown=True)
            return
        # ThumbExpandImm: i:imm3:imm8
        imm12 = ((hw & 0x0400) << 1) | ((hw2 & 0x7000) >> 4) | \
            (hw2 & 0x00FF)
        if imm12 >> 10 == 0:
            mode = (imm12 >> 8) & 3
            byte = imm12 & 0xFF
            value = {0: byte, 1: (byte << 16) | byte,
                     2: (byte << 24) | (byte << 8),
                     3: (byte << 24) | (byte << 16) | (byte << 8)
                     | byte}[mode]
        else:
            value = _ror(0x80 | (imm12 & 0x7F), (imm12 >> 7) & 0x1F)
        if opcode == 13:
            rn = 0
        self.dp_result(addr, 4, opcode, rd, rn, ("imm", value),
                       _DP[opcode], cond)

    def _thumb_dp_reg(self, hw, hw2, addr, cond):
        rn, rd, rm = hw & 0xF, (hw2 >> 8) & 0xF, hw2 & 0xF
        if hw & 0xFF00 == 0xFB00:
            # MUL/MLA/SDIV/UDIV family
            op = (hw >> 4) & 0xF
            if op == 0:
                ra = (hw2 >> 12) & 0xF
                self.forget(_VREG[rd])
                parts = [("mov", [_vr(rd), _vr(rn)], "mul"),
                         ("imul", [_vr(rd), _vr(rm)], "mul")]
                if ra != 15:
                    parts.append(("add", [_vr(rd), _vr(ra)], "mla"))
                self.expand(addr, 4, parts)
            else:
                self.forget(_VREG[rd])
                self.emit(addr, 4, "other", [_vr(rd)],
                          "sdiv/udiv" if op in (9, 11) else "dp3",
                          unknown=True)
            return
        if hw & 0xFF00 == 0xFA00:
            # Extend / CLZ / REV / shift-by-register
            op = (hw >> 4) & 0xF
            if op in (0, 1, 2, 3, 4, 5):
                sign = op in (0, 1, 2)
                self.forget(_VREG[rd])
                self.emit(addr, 4, "movsx" if sign else "movzx",
                          [_vr(rd), _vr(rm)], "extend")
            else:
                self.forget(_VREG[rd])
                self.emit(addr, 4, "other", [_vr(rd)], "dp2",
                          unknown=True)
            return
        # Shifted register: opcode hw[8:5], S hw[4]
        opc = (hw >> 5) & 0xF
        opcode = {0: 0, 1: 14, 2: 12, 4: 1, 8: 4, 10: 5,
                  11: 6, 13: 2}.get(opc)
        shift_type = (hw2 >> 4) & 3
        shift = ((hw2 >> 10) & 0x1C) | ((hw2 >> 6) & 3)
        if rn == 15 and opc in (2, 0):
            opcode = 13  # MOV register (ORR rd, pc-as-xzr, rm)
        if opc == 0 and rd == 15:
            opcode = 8   # TST
        if opc == 8 and rd == 15:
            opcode = 11  # CMN
        if opc == 13 and rd == 15:
            opcode = 10  # CMP
        if opcode is None:
            self.forget(_VREG[rd])
            self.emit(addr, 4, "other", [_vr(rd)], "dp-reg",
                      unknown=True)
            return
        mn = {0: "shl", 1: "shr", 2: "sar", 3: "shr"}[shift_type]
        operand2 = ("reg", _vr(rm), mn if shift else None, shift)
        self.dp_result(addr, 4, opcode, rd, rn if opcode != 13 else 0,
                       operand2, _DP[opcode], cond)


def decode_arm32_ir(data: bytes, addr: int = 0, thumb: bool = False,
                    max_insns: int = _MAX_INSNS) -> list:
    """Decode ARM32 ``data`` at ``addr`` into body IR."""
    return _Backend(bytes(data), int(addr), thumb).run(max_insns)
