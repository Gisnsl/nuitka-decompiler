"""AArch64 backend: machine code -> body-recovery IR.

Decodes the integer instruction subset compiled Nuitka code uses at
-O2 and normalises it to the virtual machine described in
:mod:`nuitka_decompiler.body_ir`:

- ``x0..x7`` (AAPCS64 arguments, ``x0`` also the return register)
  rename to ``rdi,rsi,rdx,rcx,r8,r9,r10,r11``; ``sp`` -> ``rsp``,
  ``x29`` (frame pointer) -> ``rbp``, ``x30`` -> ``lr``; ``x8..x28``
  keep their names.  ``w`` registers are the same virtual register
  with a 32-bit operand size (a ``w`` write zero-extends, exactly
  like the executor's partial-register rule).
- ``bl``/``blr`` -> ``call``; ``b``/``b.cond``/``cbz``/``cbnz``/
  ``tbz``/``tbnz`` -> ``jmp``/``jcc`` (compare-and-branch expands to
  ``cmp`` + ``jcc``); ``ret`` -> ``ret``; ``br`` -> ``jmp`` register
  (or ``call`` + ``ret`` when the register was proven loaded from a
  GOT slot: a tail call through the GOT).
- Address materialisation is tracked linearly: ``adrp``/``adr``,
  ``movz``/``movk``/``movn`` and ``ldr`` literal record a proven
  absolute address per register; a following ``add``/``ldr``/``str``
  through it becomes a ``lea``/memory operand with ``rip_target``
  set, which is how module constants (``mod_consts`` slots), GOT
  imports and C strings resolve.  Tracking is invalidated at every
  branch target and on every register write/call, so an address is
  only claimed when the materialisation dominates the use in
  straight-line code.
- ``ldp``/``stp`` and pre/post-indexed loads/stores expand to
  individual ``mov`` instructions plus the ``rsp`` adjustment;
  ``csel``/``cset`` expand to ``mov`` + ``cmovcc`` against the flags
  of the preceding compare; shifted/extended-register ``add``
  becomes ``lea`` with index/scale; three-operand ALU forms become
  ``mov`` + two-operand form.

Everything else (FP/SIMD, atomics, system instructions, ...) is an
``unknown`` IR instruction carrying its architecture mnemonic: it
invalidates its destination and is named in the body unknowns,
never guessed.  Pure stdlib; bounded linear sweep.
"""

from __future__ import annotations

import struct

from .body_ir import IRInsn, imm, mem, reg

__all__ = ["decode_aarch64_ir"]

_MAX_INSNS = 200_000

# Virtual register names by hardware number.
_VREG = (["rdi", "rsi", "rdx", "rcx", "r8", "r9", "r10", "r11"]
         + ["x%d" % i for i in range(8, 29)] + ["rbp", "lr"])
_CC = ["e", "ne", "ae", "b", "s", "ns", "vs", "vc",
       "a", "be", "ge", "l", "g", "le", "al", "nv"]
_CC_NAME = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
            "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]


def _vr(n: int, sf: int = 1, sp_ok: bool = False) -> dict:
    if n == 31:
        return reg("rsp" if sp_ok else "xzr", 64 if sf else 32)
    return reg(_VREG[n], 64 if sf else 32)


def _sign_extend(value: int, bits: int) -> int:
    if value >> (bits - 1):
        value -= 1 << bits
    return value


def _logical_imm(word: int, sf: int):
    """Decode a logical (bitmask) immediate, or None if reserved."""
    n = (word >> 22) & 1
    immr = (word >> 16) & 0x3F
    imms = (word >> 10) & 0x3F
    if sf == 0 and n:
        return None
    # Highest set bit of ~imms determines the element size.
    levels = (n << 6) | (~imms & 0x3F)
    if levels == 0:
        return None
    esize = 1 << (levels.bit_length() - 1)
    if esize < 2 or esize > (64 if sf else 32):
        return None
    s = imms & (esize - 1)
    r = immr & (esize - 1)
    if s == esize - 1:
        return None
    elem = (1 << (s + 1)) - 1
    elem = ((elem >> r) | (elem << (esize - r))) & ((1 << esize) - 1) \
        if r else elem
    value = 0
    for shift in range(0, 64 if sf else 32, esize):
        value |= elem << shift
    return value


class _Backend:
    def __init__(self, data: bytes, addr: int):
        self.data = data
        self.addr = addr
        self.out: list[IRInsn] = []
        # virtual reg -> proven absolute address
        self.known: dict[str, int] = {}
        # virtual reg -> proven GOT-slot address it was loaded from
        self.got_load: dict[str, int] = {}
        self.branch_targets: set[int] = set()

    # -- emission helpers -------------------------------------------
    def emit(self, addr, size, mnemonic, operands=(), arch="",
             unknown=False):
        # xzr/wzr reads as the constant 0 (it is never a destination
        # in the forms that reach here: cmp/tst are already folded).
        fixed = []
        for i, op in enumerate(operands):
            if isinstance(op, dict) and op.get("kind") == "reg" \
                    and op.get("name") == "xzr" and i > 0:
                fixed.append(imm(0))
            else:
                fixed.append(op)
        self.out.append(IRInsn(addr, size, mnemonic, fixed,
                               unknown, b"", arch or mnemonic))

    def expand(self, addr, parts):
        """Emit an expansion: shared addr, size on the last part."""
        for i, (mnemonic, operands, arch) in enumerate(parts):
            size = 4 if i == len(parts) - 1 else 0
            self.emit(addr, size, mnemonic, operands, arch)

    def forget(self, name):
        self.known.pop(name, None)
        self.got_load.pop(name, None)

    def forget_caller_saved(self):
        for name in list(self.known) + list(self.got_load):
            if name not in ("rbp",) and not (
                    name.startswith("x") and name[1:].isdigit()
                    and 19 <= int(name[1:]) <= 28):
                self.forget(name)

    # -- main sweep ---------------------------------------------------
    def run(self, max_insns: int):
        usable = len(self.data) - (len(self.data) % 4)
        words = [struct.unpack_from("<I", self.data, off)[0]
                 for off in range(0, usable, 4)]
        # First pass: branch targets invalidate address tracking.
        for i, word in enumerate(words):
            addr = self.addr + 4 * i
            target = self._branch_target(word, addr)
            if target is not None:
                self.branch_targets.add(target)
        for i, word in enumerate(words):
            if len(self.out) >= max_insns:
                break
            addr = self.addr + 4 * i
            if addr in self.branch_targets and i:
                # Caller-saved address materialisations do not
                # survive a merge; callee-saved bases (the usual
                # mod_consts/GOT base in x19-x28) do.
                self.forget_caller_saved()
            self.decode_word(word, addr)
        return self.out

    @staticmethod
    def _branch_target(word, addr):
        if word & 0x7C000000 == 0x14000000 and not word >> 31:
            return addr + (_sign_extend(word & 0x03FFFFFF, 26) << 2)
        if word & 0xFF000010 == 0x54000000:
            return addr + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
        if word & 0x7E000000 in (0x34000000, 0x36000000):
            if word & 0x7E000000 == 0x34000000:
                return addr + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
            return addr + (_sign_extend((word >> 5) & 0x3FFF, 14) << 2)
        return None

    # -- operand builders ---------------------------------------------
    def mem_op(self, rn: int, disp: int, size_bits: int = 64):
        """Memory operand, resolving a proven base address."""
        base = _vr(rn, 1, sp_ok=True)["name"]
        if base in self.known and base != "rsp":
            return mem(None, 0, size=size_bits,
                       rip_target=self.known[base] + disp)
        return mem(base, disp, size=size_bits)

    # -- decoder --------------------------------------------------------
    def decode_word(self, word: int, addr: int):
        sf = word >> 31
        rd, rn, rm = word & 0x1F, (word >> 5) & 0x1F, (word >> 16) & 0x1F

        # BL / B
        if word & 0x7C000000 == 0x14000000:
            target = addr + (_sign_extend(word & 0x03FFFFFF, 26) << 2)
            if word >> 31:
                self.emit(addr, 4, "call", [imm(target)], "bl")
                self.forget_caller_saved()
            else:
                self.emit(addr, 4, "jmp", [imm(target)], "b")
            return
        # B.cond
        if word & 0xFF000010 == 0x54000000:
            cc = word & 0xF
            target = addr + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
            if cc >= 14:
                self.emit(addr, 4, "jmp", [imm(target)], "b.al")
            else:
                self.emit(addr, 4, "j" + _CC[cc], [imm(target)],
                          "b." + _CC_NAME[cc])
            return
        # CBZ / CBNZ
        if word & 0x7E000000 == 0x34000000:
            target = addr + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
            name = "cbnz" if word & 0x01000000 else "cbz"
            cc = "ne" if word & 0x01000000 else "e"
            self.expand(addr, [
                ("cmp", [_vr(rd, sf), imm(0)], name),
                ("j" + cc, [imm(target)], name),
            ])
            return
        # TBZ / TBNZ
        if word & 0x7E000000 == 0x36000000:
            target = addr + (_sign_extend((word >> 5) & 0x3FFF, 14) << 2)
            bit = ((word >> 26) & 0x20) | ((word >> 19) & 0x1F)
            name = "tbnz" if word & 0x01000000 else "tbz"
            cc = "ne" if word & 0x01000000 else "e"
            self.expand(addr, [
                ("test", [_vr(rd, 1), imm(1 << bit)], name),
                ("j" + cc, [imm(target)], name),
            ])
            return
        # BR / BLR / RET
        if word & 0xFFFFFC1F in (0xD61F0000, 0xD63F0000, 0xD65F0000):
            name = {0xD61F0000: "br", 0xD63F0000: "blr",
                    0xD65F0000: "ret"}[word & 0xFFFFFC1F]
            vreg = _vr(rn, 1)
            if name == "ret":
                self.emit(addr, 4, "ret", [], "ret")
            elif name == "blr":
                self.emit(addr, 4, "call", [vreg], "blr")
                self.forget_caller_saved()
            elif vreg["name"] in self.got_load:
                # Tail call through a proven GOT slot.
                slot = self.got_load[vreg["name"]]
                self.expand(addr, [
                    ("call", [mem(None, 0, rip_target=slot)], "br"),
                    ("ret", [], "br"),
                ])
            else:
                self.emit(addr, 4, "jmp", [vreg], "br")
            return
        # ADR / ADRP
        if word & 0x1F000000 == 0x10000000:
            imm21 = _sign_extend(
                ((word >> 3) & 0x1FFFFC) | ((word >> 29) & 3), 21)
            dst = _vr(rd, 1)
            if word >> 31:
                target = (addr & ~0xFFF) + (imm21 << 12)
                arch = "adrp"
            else:
                target = addr + imm21
                arch = "adr"
            self.known[dst["name"]] = target
            self.got_load.pop(dst["name"], None)
            self.emit(addr, 4, "lea",
                      [dst, mem(None, 0, rip_target=target)], arch)
            return
        # ADD/SUB immediate (incl. CMP/CMN)
        if word & 0x1F000000 == 0x11000000:
            is_sub = bool(word & 0x40000000)
            set_flags = bool(word & 0x20000000)
            shift = 12 if (word >> 22) & 3 == 1 else 0
            value = ((word >> 10) & 0xFFF) << shift
            src = _vr(rn, sf, sp_ok=True)
            if set_flags and rd == 31:
                self.emit(addr, 4, "cmp", [src, imm(value)],
                          "cmn" if not is_sub else "cmp")
                return
            dst = _vr(rd, sf, sp_ok=True)
            arch = ("subs" if set_flags else "sub") if is_sub else \
                ("adds" if set_flags else "add")
            if not is_sub and src["name"] in self.known \
                    and src["name"] != "rsp":
                target = self.known[src["name"]] + value
                self.known[dst["name"]] = target
                self.got_load.pop(dst["name"], None)
                self.emit(addr, 4, "lea",
                          [dst, mem(None, 0, rip_target=target)], arch)
                return
            if dst["name"] == "rbp" and src["name"] == "rsp" \
                    and not is_sub:
                # Frame-pointer setup: lea rbp, [rsp + value]; the
                # executor records the frame offset from this form.
                self.emit(addr, 4, "lea",
                          [dst, mem("rsp", value)], arch)
                self.forget(dst["name"])
                return
            self.forget(dst["name"])
            if dst["name"] == src["name"]:
                self.emit(addr, 4, "sub" if is_sub else "add",
                          [dst, imm(value)], arch)
            else:
                self.expand(addr, [
                    ("mov", [dst, src], arch),
                    ("sub" if is_sub else "add", [dst, imm(value)], arch),
                ])
            return
        # MOVZ / MOVK / MOVN
        if word & 0x1F800000 == 0x12800000:
            opc = (word >> 29) & 3
            shift = ((word >> 21) & 3) * 16
            value = (word >> 5) & 0xFFFF
            dst = _vr(rd, sf)
            name = {0: "movn", 2: "movz", 3: "movk"}.get(opc)
            if name is None:
                self.emit(addr, 4, "other", [dst], "movwide",
                          unknown=True)
                self.forget(dst["name"])
                return
            if name == "movz":
                full = value << shift
                self.known[dst["name"]] = full
                self.got_load.pop(dst["name"], None)
                self.emit(addr, 4, "mov", [dst, imm(full)], name)
            elif name == "movn":
                full = (~(value << shift)) & ((1 << 64) - 1 if sf
                                               else (1 << 32) - 1)
                self.forget(dst["name"])
                self.emit(addr, 4, "mov", [dst, imm(full)], name)
            else:  # movk: insert into the known/current value
                base = self.known.get(dst["name"])
                if base is not None:
                    full = (base & ~(0xFFFF << shift)) | (value << shift)
                    self.known[dst["name"]] = full
                    self.emit(addr, 4, "mov", [dst, imm(full)], name)
                else:
                    self.forget(dst["name"])
                    self.emit(addr, 4, "other", [dst], name,
                              unknown=True)
            return
        # Logical immediate AND/ORR/EOR/ANDS (incl. TST, MOV bitmask)
        if word & 0x1F800000 == 0x12000000:
            opc = (word >> 29) & 3
            value = _logical_imm(word, sf)
            dst, src = _vr(rd, sf, sp_ok=True), _vr(rn, sf)
            name = ["and", "orr", "eor", "ands"][opc]
            if value is None:
                self.emit(addr, 4, "other", [dst], name, unknown=True)
                self.forget(dst["name"])
                return
            if opc == 3 and rd == 31:
                self.emit(addr, 4, "test", [src, imm(value)], "tst")
                return
            if opc == 1 and rn == 31:
                self.forget(dst["name"])
                self.emit(addr, 4, "mov", [dst, imm(value)], "mov")
                return
            mn = {0: "and", 1: "or", 2: "xor", 3: "and"}[opc]
            self.forget(dst["name"])
            if dst["name"] == src["name"]:
                self.emit(addr, 4, mn, [dst, imm(value)], name)
            else:
                self.expand(addr, [("mov", [dst, src], name),
                                   (mn, [dst, imm(value)], name)])
            return
        # Data-processing register: ADD/SUB/AND/ORR/EOR shifted reg,
        # and extended-register ADD/SUB.
        if word & 0x1F000000 in (0x0A000000, 0x0B000000):
            self._dp_register(word, addr)
            return
        # Conditional compare CCMP/CCMN: flag-only, not modelled.
        if word & 0x1FE00C00 == 0x1A400800:
            self.emit(addr, 4, "other", [],
                      "ccmn" if word & 0x40000000 else "ccmp",
                      unknown=True)
            return
        # Conditional select CSEL/CSINC/CSINV/CSNEG (incl. CSET)
        if word & 0x1FE00C00 == 0x1A800000:
            self._csel(word, addr)
            return
        # MADD/MSUB/MUL, SDIV/UDIV, shifts by register, etc.
        if word & 0x1F000000 == 0x1B000000:
            self._dp_three(word, addr)
            return
        if word & 0x1FE00000 == 0x1AC00000:
            # SDIV/UDIV/LSLV/LSRV/ASRV/RORV/CRC: only shifts map.
            opc = (word >> 10) & 0x3F
            dst, src, src2 = _vr(rd, sf), _vr(rn, sf), _vr(rm, sf)
            names = {8: ("shl", "lsl"), 9: ("shr", "lsr"),
                     10: ("sar", "asr")}
            if opc in names:
                mn, arch = names[opc]
                self.forget(dst["name"])
                self.expand(addr, [("mov", [dst, src], arch),
                                   (mn, [dst, src2], arch)])
            else:
                arch = {2: "udiv", 3: "sdiv"}.get(opc, "dp2")
                self.forget(dst["name"])
                self.emit(addr, 4, "other", [dst], arch, unknown=True)
            return
        # Bitfield UBFM/SBFM/BFM (shifts/extends aliases)
        if word & 0x1F800000 in (0x13000000, 0x53000000, 0x33000000):
            self._bitfield(word, addr)
            return
        # EXTR (ROR immediate)
        if word & 0x1F800000 == 0x13800000:
            dst = _vr(rd, sf)
            self.forget(dst["name"])
            self.emit(addr, 4, "other", [dst], "extr", unknown=True)
            return
        # LDR literal
        if word & 0x3B000000 == 0x18000000:
            opc = (word >> 30) & 3
            target = addr + (_sign_extend((word >> 5) & 0x7FFFF, 19) << 2)
            if opc == 3:  # PRFM: prefetch, no semantics
                self.emit(addr, 4, "nop", [], "prfm")
                return
            dst = _vr(rd, 1 if opc else 0)
            self.forget(dst["name"])
            # The literal itself is a proven address (GOT slot or
            # absolute pointer); loading through it names the slot.
            self.got_load[dst["name"]] = target
            self.emit(addr, 4, "mov",
                      [dst, mem(None, 0, size=64 if opc else 32,
                                rip_target=target)],
                      "ldrsw" if opc == 2 else "ldr")
            return
        # Load/store unsigned immediate
        if word & 0x3B000000 == 0x39000000:
            self._ldst_imm(word, addr, signed=False)
            return
        # Load/store unscaled / pre / post index
        if word & 0x3B200C00 == 0x38000000:
            self._ldst_imm(word, addr, signed=True)
            return
        # Load/store register offset
        if word & 0x3B200C00 == 0x38200800:
            self._ldst_reg(word, addr)
            return
        # LDP/STP signed offset / pre / post
        if word & 0x3A000000 == 0x28000000:
            self._ldp_stp(word, addr)
            return
        # Barriers / hints / nop
        if word & 0xFFFFF01F == 0xD503201F or word == 0xD503201F:
            self.emit(addr, 4, "nop", [], "hint")
            return
        if word & 0xFFC00000 == 0xD5000000:
            self.emit(addr, 4, "nop", [], "barrier")
            return
        # Anything else: named unknown, destination invalidated when
        # the low register field is plausibly a destination.
        self.emit(addr, 4, "other", [_vr(rd, sf)], "aarch64:%08x" % word,
                  unknown=True)
        self.forget(_vr(rd, sf)["name"])

    # -- sub-decoders ---------------------------------------------------
    def _dp_register(self, word, addr):
        sf = word >> 31
        opc = (word >> 29) & 3
        rd, rn, rm = word & 0x1F, (word >> 5) & 0x1F, (word >> 16) & 0x1F
        set_flags = bool(word & 0x20000000)
        is_sub = opc in (2, 3)
        extended = bool(word & 0x00200000) and \
            (word & 0x1FE00000) == 0x0B200000
        dst = _vr(rd, sf, sp_ok=True)
        src = _vr(rn, sf, sp_ok=True)
        src2 = _vr(rm, sf)
        if extended:
            option = (word >> 13) & 7
            shift = (word >> 10) & 7
            arch = "sub" if is_sub else "add"
            if set_flags and rd == 31:
                self.emit(addr, 4, "cmp", [src, src2], "cmp")
                return
            self.forget(dst["name"])
            if not is_sub and shift <= 3 and option in (3, 7):
                # add rd, rn, rm, lsl #shift == lea rd, [rn+rm*scale]
                base = src["name"] if src["name"] != "xzr" else None
                self.emit(addr, 4, "lea",
                          [dst, mem(base, 0, index=src2["name"],
                                    scale=1 << shift)], arch)
            elif dst["name"] == src["name"] and not shift:
                self.emit(addr, 4, "sub" if is_sub else "add",
                          [dst, src2], arch)
            else:
                parts = [("mov", [dst, src], arch)]
                if shift:
                    parts.append(("shl", [src2, imm(shift)], arch)
                                 if False else
                                 ("mov", [reg("scratch0"), src2], arch))
                    parts.append(("shl", [reg("scratch0"), imm(shift)], arch))
                    src2 = reg("scratch0")
                parts.append(("sub" if is_sub else "add",
                              [dst, src2], arch))
                self.expand(addr, parts)
            return
        # Shifted register form.
        shift_type = (word >> 22) & 3
        shift = (word >> 10) & 0x3F
        family = (word >> 24) & 0x1F
        if family == 0x0B:              # ADD/SUB shifted
            arch = ("subs" if set_flags else "sub") if is_sub else \
                ("adds" if set_flags else "add")
            mn = "sub" if is_sub else "add"
            if set_flags and rd == 31:
                if shift == 0:
                    self.emit(addr, 4, "cmp", [src, src2], "cmp")
                else:
                    self.expand(addr, [
                        ("mov", [reg("scratch0"), src2], "cmp"),
                        ({"lsl": "shl", "lsr": "shr", "asr": "sar"}.get(
                            ["lsl", "lsr", "asr", "ror"][shift_type],
                            "shl"), [reg("scratch0"), imm(shift)], "cmp"),
                        ("cmp", [src, reg("scratch0")], "cmp"),
                    ])
                return
            # mov rd, rm (MOV register alias: orr rd, xzr, rm)
            self.forget(dst["name"])
            if False:
                self.emit(addr, 4, "mov", [dst, src2], "mov")
                # Address provenance follows a plain register move.
                if src2["name"] in self.known:
                    self.known[dst["name"]] = self.known[src2["name"]]
                if src2["name"] in self.got_load:
                    self.got_load[dst["name"]] = \
                        self.got_load[src2["name"]]
                return
            if not is_sub and shift <= 3 and shift_type == 0 \
                    and src["name"] != "xzr":
                self.emit(addr, 4, "lea",
                          [dst, mem(src["name"], 0,
                                    index=src2["name"],
                                    scale=1 << shift)], arch)
                return
            parts = [("mov", [dst, src], arch)]
            if shift:
                parts.append(("mov", [reg("scratch0"), src2], arch))
                parts.append((
                    {"lsl": "shl", "lsr": "shr", "asr": "sar"}.get(
                        ["lsl", "lsr", "asr", "ror"][shift_type], "shl"),
                    [reg("scratch0"), imm(shift)], arch))
                src2 = reg("scratch0")
            parts.append((mn, [dst, src2], arch))
            self.expand(addr, parts)
            return
        # Logical shifted register AND/ORR/EOR/ANDS
        arch = ["and", "orr", "eor", "ands"][opc]
        mn = {0: "and", 1: "or", 2: "xor", 3: "and"}[opc]
        if opc == 3 and rd == 31:
            self.emit(addr, 4, "test", [src, src2], "tst")
            return
        if opc == 1 and rn == 31 and shift == 0:
            # MOV register.
            self.emit(addr, 4, "mov", [dst, src2], "mov")
            self.forget(dst["name"])
            if src2["name"] in self.known:
                self.known[dst["name"]] = self.known[src2["name"]]
            if src2["name"] in self.got_load:
                self.got_load[dst["name"]] = self.got_load[src2["name"]]
            return
        if opc == 1 and rn == 31 and shift_type == 0 and shift:
            self.forget(dst["name"])
            self.expand(addr, [("mov", [dst, src2], "lsl"),
                               ("shl", [dst, imm(shift)], "lsl")])
            return
        self.forget(dst["name"])
        parts = [("mov", [dst, src], arch)]
        if shift:
            parts.append(("mov", [reg("scratch0"), src2], arch))
            parts.append((
                {"lsl": "shl", "lsr": "shr", "asr": "sar"}.get(
                    ["lsl", "lsr", "asr", "ror"][shift_type], "shl"),
                [reg("scratch0"), imm(shift)], arch))
            src2 = reg("scratch0")
        # MVN: orr rd, xzr, rm with invert bit.
        if word & 0x00400000 and opc == 1:
            parts = [("mov", [dst, src2], "mvn"),
                     ("not", [dst], "mvn")]
            self.expand(addr, parts)
            return
        parts.append((mn, [dst, src2], arch))
        self.expand(addr, parts)

    def _csel(self, word, addr):
        sf = word >> 31
        rd, rn, rm = word & 0x1F, (word >> 5) & 0x1F, (word >> 16) & 0x1F
        cond = (word >> 12) & 0xF
        op = (word >> 10) & 3
        dst, src, src2 = _vr(rd, sf), _vr(rn, sf), _vr(rm, sf)
        arch = ["csel", "csinc", "csinv", "csneg"][op]
        self.forget(dst["name"])
        if cond >= 14:
            self.emit(addr, 4, "mov", [dst, src], arch)
            return
        # rd = cond ? rn : (rm | rm+1 | ~rm | -rm)
        if op == 0:
            false_expr = src2
            parts = [("mov", [dst, false_expr], arch),
                     ("cmov" + _CC[cond], [dst, src], arch)]
        elif rn == 31 and rm == 31 and op == 1:
            parts = [("mov", [dst, imm(0)], "cset"),
                     ("cmov" + _CC[cond], [dst, imm(1)], "cset")]
        else:
            parts = [("mov", [dst, src2], arch)]
            if op == 1:
                parts.append(("inc", [dst], arch))
            elif op == 2:
                parts.append(("not", [dst], arch))
            elif op == 3:
                parts.append(("neg", [dst], arch))
            parts.append(("cmov" + _CC[cond], [dst, src], arch))
        self.expand(addr, parts)

    def _dp_three(self, word, addr):
        sf = word >> 31
        rd, rn, rm = word & 0x1F, (word >> 5) & 0x1F, (word >> 16) & 0x1F
        ra = (word >> 10) & 0x1F
        dst, src, src2 = _vr(rd, sf), _vr(rn, sf), _vr(rm, sf)
        self.forget(dst["name"])
        if (word >> 24) & 0x1F == 0x1B and not (word >> 21) & 7:
            # MADD/MSUB (MUL/MNEG when ra is xzr)
            arch = "msub" if word & 0x8000 else "madd"
            parts = [("mov", [dst, src], arch),
                     ("imul", [dst, src2], arch)]
            if ra != 31:
                parts.append(("sub" if word & 0x8000 else "add",
                              [dst, _vr(ra, sf)], arch))
            elif word & 0x8000:
                parts.append(("neg", [dst], arch))
            self.expand(addr, parts)
            return
        self.emit(addr, 4, "other", [dst], "dp3:%08x" % word,
                  unknown=True)

    def _bitfield(self, word, addr):
        sf = word >> 31
        opc = (word >> 29) & 3
        rd, rn = word & 0x1F, (word >> 5) & 0x1F
        immr, imms = (word >> 16) & 0x3F, (word >> 10) & 0x3F
        dst, src = _vr(rd, sf), _vr(rn, sf)
        self.forget(dst["name"])
        width = 64 if sf else 32
        if opc == 2:  # UBFM: lsr / lsl / uxtb / uxth / uxtw
            if imms == width - 1:
                self.expand(addr, [("mov", [dst, src], "lsr"),
                                   ("shr", [dst, imm(immr)], "lsr")])
            elif imms + 1 == immr:
                self.expand(addr, [("mov", [dst, src], "lsl"),
                                   ("shl", [dst, imm(width - immr)],
                                    "lsl")])
            elif immr == 0 and imms in (7, 15, 31):
                self.emit(addr, 4, "movzx", [dst, src], "uxt")
            else:
                self.emit(addr, 4, "other", [dst], "ubfm", unknown=True)
            return
        if opc == 0:  # SBFM: asr / sxtb / sxth / sxtw
            if imms == width - 1:
                self.expand(addr, [("mov", [dst, src], "asr"),
                                   ("sar", [dst, imm(immr)], "asr")])
            elif immr == 0 and imms in (7, 15, 31):
                self.emit(addr, 4, "movsx", [dst, src], "sxt")
            else:
                self.emit(addr, 4, "other", [dst], "sbfm", unknown=True)
            return
        self.emit(addr, 4, "other", [dst], "bfm", unknown=True)

    def _ldst_imm(self, word, addr, signed: bool):
        size = (word >> 30) & 3
        opc = (word >> 22) & 3
        rn, rt = (word >> 5) & 0x1F, word & 0x1F
        if signed:
            disp = _sign_extend((word >> 12) & 0x1FF, 9)
            mode = (word >> 10) & 3  # 0 unscaled, 1 post, 3 pre
        else:
            disp = ((word >> 10) & 0xFFF) << size
            mode = 0
        is_load = opc in (1, 2, 3)
        sign_extend = opc in (2, 3)
        reg_sf = 1 if (size == 3 or sign_extend) else 0
        vreg = _vr(rt, reg_sf)
        base = _vr(rn, 1, sp_ok=True)
        arch = ("ldr" if is_load else "str") + \
            {0: "b", 1: "h", 2: "", 3: ""}[size] + \
            ("s" if sign_extend else "")
        parts = []
        eff_disp = disp if mode != 1 else 0
        operand = self.mem_op(rn, eff_disp, 8 << size)
        if mode == 3:  # pre-index: base += disp first
            if base["name"] == "rsp":
                parts.append(("sub" if disp < 0 else "add",
                              [reg("rsp"), imm(abs(disp))], arch))
                operand = mem("rsp", 0, size=8 << size)
            else:
                parts.append(("add", [base, imm(disp)], arch))
                operand = self.mem_op(rn, 0, 8 << size)
        if is_load:
            mn = "movsx" if sign_extend else \
                ("movzx" if size < 2 else "mov")
            parts.append((mn, [vreg, operand], arch))
            self.forget(vreg["name"])
            if operand.get("rip_target") is not None:
                self.got_load[vreg["name"]] = operand["rip_target"]
        else:
            parts.append(("mov", [operand, vreg], arch))
        if mode == 1:  # post-index
            if base["name"] == "rsp":
                parts.append(("sub" if disp < 0 else "add",
                              [reg("rsp"), imm(abs(disp))], arch))
            else:
                parts.append(("add", [base, imm(disp)], arch))
                self.forget(base["name"])
        self.expand(addr, parts)

    def _ldst_reg(self, word, addr):
        size = (word >> 30) & 3
        opc = (word >> 22) & 3
        rn, rt, rm = (word >> 5) & 0x1F, word & 0x1F, (word >> 16) & 0x1F
        option = (word >> 13) & 7
        shift = ((word >> 12) & 1) * size
        is_load = opc in (1, 2, 3)
        sign_extend = opc in (2, 3)
        vreg = _vr(rt, 1 if (size == 3 or sign_extend) else 0)
        base = _vr(rn, 1, sp_ok=True)
        index = _vr(rm, 1)
        arch = ("ldr" if is_load else "str") + \
            {0: "b", 1: "h", 2: "", 3: ""}[size]
        operand = mem(base["name"], 0, index=index["name"],
                      scale=1 << shift, size=8 << size)
        if is_load:
            mn = "movsx" if sign_extend else \
                ("movzx" if size < 2 else "mov")
            self.emit(addr, 4, mn, [vreg, operand], arch)
            self.forget(vreg["name"])
        else:
            self.emit(addr, 4, "mov", [operand, vreg], arch)

    def _ldp_stp(self, word, addr):
        opc = (word >> 30) & 3
        mode = (word >> 23) & 3  # 1 post, 2 signed, 3 pre (0 = SIMD)
        is_load = bool(word & 0x00400000)
        if opc == 0:
            sf, scale = 0, 2
        elif opc == 2:
            sf, scale = 1, 3
        else:
            self.emit(addr, 4, "other", [_vr(word & 0x1F, 1)],
                      "ldp/stp-simd", unknown=True)
            return
        disp = _sign_extend((word >> 15) & 0x7F, 7) << scale
        rn = (word >> 5) & 0x1F
        rt, rt2 = word & 0x1F, (word >> 10) & 0x1F
        base = _vr(rn, 1, sp_ok=True)
        arch = "ldp" if is_load else "stp"
        slot = 8 if sf else 4
        parts = []
        eff = disp if mode == 2 else 0
        if mode == 3:
            if base["name"] == "rsp":
                parts.append(("sub" if disp < 0 else "add",
                              [reg("rsp"), imm(abs(disp))], arch))
            else:
                parts.append(("add", [base, imm(disp)], arch))
        for i, r in enumerate((rt, rt2)):
            vreg = _vr(r, sf)
            operand = self.mem_op(rn, eff + i * slot, slot * 8) \
                if mode == 2 else mem(base["name"], i * slot,
                                      size=slot * 8)
            if is_load:
                parts.append(("mov", [vreg, operand], arch))
                self.forget(vreg["name"])
                if operand.get("rip_target") is not None:
                    self.got_load[vreg["name"]] = operand["rip_target"]
            else:
                parts.append(("mov", [operand, vreg], arch))
        if mode == 1:
            if base["name"] == "rsp":
                parts.append(("sub" if disp < 0 else "add",
                              [reg("rsp"), imm(abs(disp))], arch))
            else:
                parts.append(("add", [base, imm(disp)], arch))
                self.forget(base["name"])
        self.expand(addr, parts)


def decode_aarch64_ir(data: bytes, addr: int = 0,
                      max_insns: int = _MAX_INSNS) -> list:
    """Decode AArch64 ``data`` at ``addr`` into body IR."""
    return _Backend(bytes(data), int(addr)).run(max_insns)
