"""Attribute native functions to Python code records.

Pure stdlib only: the scan below is a bounded byte-pattern
recogniser for the few instruction shapes that carry attribution
evidence, not a disassembler.

Evidence used, in decreasing strength:

1. ``loadConstantsBlob(tstate, &mod_consts, "<module>")`` call sites:
   a lea of the constants-array base into the second argument register
   next to a lea of the module-name string into the third.  This pins
   ``mod_consts_addr`` for a named constants section exactly.
2. Function-creation sites (``Nuitka_Function_New`` and friends, often
   inlined into the module body or a parent function): a lea of the
   impl address into the first argument register, followed shortly by
   a call, with the name / qualname / code-object constants loaded
   from ``mod_consts`` slots in the same window.  Matching those slot
   indices against the constants section identifies both the impl and
   the code record it implements.
3. Code-object slot loads inside a native function: an impl loads its
   own code object (``mod_consts[code_index]``) to build its frame.
   For generators / coroutines / genexprs the *context* function that
   holds the Python body does this, while the creation site names the
   outer impl; both addresses are reported then.
4. The ``function_table_<module>`` pointer array (only emitted in some
   builds): a NULL-terminated run of function pointers in data /
   relocations.  Membership corroborates; position alone is weak
   because table order is not constants order in general.
5. Symbol names (``impl_<module>$$$function__N_<name>``,
   ``module_code_<module>``, ``mod_consts``, ``function_table_*``)
   when the binary is not stripped.

Nothing is attributed without evidence: every entry carries the
evidence strings and a confidence, and conflicts / inline bodies /
unsupported shapes land in ``unknowns`` with a named reason.

Supported reference scans: x86-64 (SysV and MS x64 argument
registers, ELF/PE/Mach-O) and arm64 (ADRP-based).  Other
architectures still get symbol/table attribution where possible and
named unknowns for the rest.  All scans are size/count bounded.
"""

from __future__ import annotations

import array
import bisect
import re
import struct
from collections import Counter, defaultdict

__all__ = ["attribute_functions"]

_MAX_TEXT_SCAN = 64 * 1024 * 1024
_MAX_DATA_SCAN = 64 * 1024 * 1024
_MAX_REFS = 2_000_000
_MAX_CALLS = 500_000
_MAX_SITES = 100_000
_MAX_MODULES = 512
_MAX_RECORDS = 100_000
_SITE_WINDOW = 0xC0          # bytes before the creation call to inspect
_SITE_CALL_GAP = 0x28        # lea impl -> call distance (x86-64)
_SITE_CALL_GAP_ARM = 0x40

_CODE_SECTION_NAMES = {
    ".text", "__text", ".plt", ".plt.sec", ".plt.got", ".init", ".fini",
}
_DATA_SECTION_HINTS = ("bss", "data", "common", "const", "rodata")
_NON_DATA_PREFIXES = (
    ".eh_frame", ".debug", ".zdebug", ".note", ".rela", ".rel.",
    ".gnu.hash", ".gnu.version", ".symtab", ".dynsym", ".dynstr",
    ".strtab", ".shstrtab", ".comment", ".got", ".plt", ".init_array",
    ".fini_array", ".dynamic", ".interp", "__eh_frame", "__debug",
    "__unwind_info", "__got", "__stubs", "__stub_helper", "__la_symbol",
)

# ELF RELATIVE relocation types by e_machine-derived arch name.
_ELF_RELATIVE = {"x86_64": 8, "x86": 8, "arm64": 1027, "arm": 23,
                 "riscv64": 3, "ppc64": 22, "s390x": 12}


# ------------------------------------------------------------------ utils

def _is_code_record(value) -> bool:
    if isinstance(value, dict):
        return "qualname" in value and "kind" in value
    return hasattr(value, "qualname") and hasattr(value, "kind")


def _rec_field(rec, name, default=None):
    if isinstance(rec, dict):
        return rec.get(name, default)
    return getattr(rec, name, default)


class _Binary:
    """Sections / functions / symbols plus address translation."""

    def __init__(self, data: bytes, fmt: dict, native_info: dict):
        self.data = data
        self.fmt = fmt or {}
        self.native = native_info or {}
        self.arch = str(self.fmt.get("arch") or "unknown")
        self.bits = int(self.fmt.get("bits") or 64)
        self.ptr = 8 if self.bits == 64 else 4
        self.image_base = int(self.native.get("image_base") or 0)
        self.sections = [s for s in (self.native.get("sections") or [])
                         if isinstance(s, dict)][:4096]
        self.functions = sorted(
            (f for f in (self.native.get("functions") or [])
             if isinstance(f, dict) and int(f.get("address") or 0) > 0),
            key=lambda f: int(f["address"]))[:200_000]
        self.func_starts = [int(f["address"]) for f in self.functions]
        self.func_start_set = set(self.func_starts)
        self.symbols = [s for s in (self.native.get("symbols") or [])
                        if isinstance(s, dict)][:200_000]
        self.code_sections = [s for s in self.sections
                              if self._is_code(s)]
        self.data_sections = [s for s in self.sections
                              if self._is_data(s)]
        self.writable_sections = [s for s in self.data_sections
                                  if self._is_writable(s)]
        self._code_ranges = [(int(s.get("address") or 0),
                              int(s.get("address") or 0)
                              + int(s.get("size") or 0))
                             for s in self.code_sections]
        self._writable_ranges = [(int(s.get("address") or 0),
                                  int(s.get("address") or 0)
                                  + int(s.get("size") or 0))
                                 for s in (self.writable_sections
                                           or self.data_sections)]

    @staticmethod
    def _sec_name(sec) -> str:
        return str(sec.get("name") or "")

    def _is_code(self, sec) -> bool:
        name = self._sec_name(sec)
        if name in _CODE_SECTION_NAMES or name.endswith(",__text"):
            return int(sec.get("size") or 0) > 0
        return name == ".text" or name.endswith("__text")

    def _is_data(self, sec) -> bool:
        name = self._sec_name(sec)
        if not name or int(sec.get("address") or 0) == 0:
            return False
        if name.startswith(_NON_DATA_PREFIXES):
            return False
        if self._is_code(sec):
            return False
        low = name.lower()
        return any(h in low for h in _DATA_SECTION_HINTS)

    def _is_writable(self, sec) -> bool:
        low = self._sec_name(sec).lower()
        if "rodata" in low or "__const" in low or low == ".rdata":
            return False
        return any(h in low for h in ("bss", "data", "common"))

    def in_sections(self, sections, addr: int, size: int = 1) -> bool:
        for sec in sections:
            lo = int(sec.get("address") or 0)
            hi = lo + int(sec.get("size") or 0)
            if lo <= addr and addr + size <= hi:
                return True
        return False

    def in_code(self, addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in self._code_ranges)

    def in_writable(self, addr: int, size: int = 1) -> bool:
        return any(lo <= addr and addr + size <= hi
                   for lo, hi in self._writable_ranges)

    def addr_to_offset(self, addr: int):
        for sec in self.sections:
            lo = int(sec.get("address") or 0)
            size = int(sec.get("size") or 0)
            if lo and lo <= addr < lo + size:
                off = int(sec.get("offset") or 0) + (addr - lo)
                if 0 <= off < len(self.data):
                    return off
                return None
        return None

    def read_cstring(self, addr: int, limit: int = 512):
        off = self.addr_to_offset(addr)
        if off is None:
            return None
        end = self.data.find(b"\x00", off, min(len(self.data),
                                                off + limit))
        if end < 0:
            return None
        try:
            return self.data[off:end].decode("utf-8")
        except UnicodeDecodeError:
            return None

    def containing_function(self, addr: int):
        k = bisect.bisect_right(self.func_starts, addr) - 1
        if k < 0:
            return None
        func = self.functions[k]
        start = int(func["address"])
        size = int(func.get("size") or 0)
        if size > 0 and start <= addr < start + size:
            return func
        if size == 0 and (k + 1 >= len(self.functions)
                          or addr < self.func_starts[k + 1]):
            return func
        return None

    def function_size(self, addr: int) -> int:
        k = bisect.bisect_left(self.func_starts, addr)
        if k < len(self.functions) and self.func_starts[k] == addr:
            size = int(self.functions[k].get("size") or 0)
            if size > 0:
                return size
            if k + 1 < len(self.functions):
                gap = self.func_starts[k + 1] - addr
                if 0 < gap <= 0x100000:
                    return gap
        return 0


# ------------------------------------------------------------- ref scans
# A ref is (insn_addr, target_addr, kind, reg) with kind in
# {"load", "lea", "store", "cmp"}.  A call is (insn_addr, target).
# A zero event is (insn_addr, reg) for xor reg,reg style clearing.

_X86_REF_RE = re.compile(
    rb"(?=(?P<rex>[\x48\x49\x4c\x4d])(?P<op>[\x8b\x8d\x89\x3b\x39])"
    rb"(?P<modrm>[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])(?P<disp>....))",
    re.DOTALL)
_X86_CALL_RE = re.compile(rb"(?=\xe8(?P<disp>....))", re.DOTALL)
_X86_ZERO_RE = re.compile(
    rb"(?=(?P<insn>\x31\xd2|\x33\xd2|\x31\xc9|\x33\xc9|"
    rb"\x45\x31\xc0|\x45\x33\xc0|\x45\x31\xc9|\x45\x33\xc9))")
_X86_ZERO_REG = {b"\x31\xd2": 2, b"\x33\xd2": 2, b"\x31\xc9": 1,
                 b"\x33\xc9": 1, b"\x45\x31\xc0": 8, b"\x45\x33\xc0": 8,
                 b"\x45\x31\xc9": 9, b"\x45\x33\xc9": 9}
_X86_OP_KIND = {0x8B: "load", 0x8D: "lea", 0x89: "store",
                0x3B: "cmp", 0x39: "cmp"}


def _scan_x86_64(binary: _Binary):
    refs, calls, zeros = [], [], []
    scanned = 0
    for sec in binary.code_sections:
        if sec["name"] not in (".text", "__text") \
                and not sec["name"].endswith(",__text"):
            continue
        size = min(int(sec.get("size") or 0), _MAX_TEXT_SCAN - scanned)
        if size <= 0:
            break
        scanned += size
        off = int(sec.get("offset") or 0)
        blob = binary.data[off:off + size]
        base = int(sec.get("address") or 0)
        for m in _X86_REF_RE.finditer(blob):
            if len(refs) >= _MAX_REFS:
                break
            rex = m.group("rex")[0]
            op = m.group("op")[0]
            modrm = m.group("modrm")[0]
            disp = struct.unpack("<i", m.group("disp"))[0]
            insn = base + m.start()
            reg = ((modrm >> 3) & 7) | ((rex & 4) << 1)
            refs.append((insn, insn + 7 + disp, _X86_OP_KIND[op], reg))
        for m in _X86_CALL_RE.finditer(blob):
            if len(calls) >= _MAX_CALLS:
                break
            disp = struct.unpack("<i", m.group("disp"))[0]
            insn = base + m.start()
            target = insn + 5 + disp
            if binary.in_code(target):
                calls.append((insn, target))
        for m in _X86_ZERO_RE.finditer(blob):
            zeros.append((base + m.start(),
                          _X86_ZERO_REG[m.group("insn")]))
    refs.sort()
    calls.sort()
    zeros.sort()
    return refs, calls, zeros


def _scan_arm64(binary: _Binary):
    refs, calls, zeros = [], [], []
    scanned = 0
    for sec in binary.code_sections:
        if sec["name"] not in (".text", "__text") \
                and not sec["name"].endswith(",__text"):
            continue
        size = min(int(sec.get("size") or 0), _MAX_TEXT_SCAN - scanned)
        if size <= 0:
            break
        scanned += size
        off = int(sec.get("offset") or 0)
        base = int(sec.get("address") or 0)
        blob = binary.data[off:off + size]
        adrp = {}  # reg -> (page_addr, insn_addr)
        for i in range(0, len(blob) - 3, 4):
            if len(refs) >= _MAX_REFS:
                break
            insn = struct.unpack_from("<I", blob, i)[0]
            pc = base + i
            if insn & 0x9F000000 == 0x90000000:  # ADRP
                rd = insn & 31
                imm = ((insn >> 5) & 0x7FFFF) << 2 | ((insn >> 29) & 3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                adrp[rd] = ((pc & ~0xFFF) + (imm << 12), pc)
            elif insn & 0xFF000000 == 0x91000000:  # ADD imm (64-bit)
                rd, rn = insn & 31, (insn >> 5) & 31
                if rn in adrp and pc - adrp[rn][1] <= 0x40:
                    imm12 = (insn >> 10) & 0xFFF
                    if insn & (1 << 22):
                        imm12 <<= 12
                    refs.append((pc, adrp[rn][0] + imm12, "lea", rd))
            elif insn & 0xFFC00000 in (0xF9400000, 0xF9000000):
                # LDR/STR unsigned offset, 64-bit
                rt, rn = insn & 31, (insn >> 5) & 31
                if rn in adrp and pc - adrp[rn][1] <= 0x40:
                    offset = ((insn >> 10) & 0xFFF) * 8
                    kind = "load" if insn & 0xFFC00000 == 0xF9400000 \
                        else "store"
                    refs.append((pc, adrp[rn][0] + offset, kind, rt))
            elif insn >> 26 == 0b100101:  # BL
                imm = insn & 0x3FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                target = pc + imm * 4
                if binary.in_code(target) and len(calls) < _MAX_CALLS:
                    calls.append((pc, target))
            elif insn & 0xFFE0FFE0 == 0xAA0003E0:  # MOV reg, XZR
                zeros.append((pc, insn & 31))
    refs.sort()
    calls.sort()
    zeros.sort()
    return refs, calls, zeros


class _ArgRegs:
    """Argument registers for the creation-site pattern."""

    def __init__(self, binary: _Binary):
        fmt_name = str(binary.fmt.get("format") or "")
        if binary.arch == "arm64":
            self.impl, self.name, self.qual = 0, 1, 2
            self.code_regs = {3, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28}
            self.blob_base, self.blob_name = 1, 2
            self.call_gap = _SITE_CALL_GAP_ARM
        elif fmt_name == "PE":
            # MS x64: rcx, rdx, r8, r9
            self.impl, self.name, self.qual = 1, 2, 8
            self.code_regs = {9, 3, 5, 12, 13, 14, 15}
            self.blob_base, self.blob_name = 2, 8
            self.call_gap = _SITE_CALL_GAP
        else:
            # SysV x86-64: rdi, rsi, rdx, rcx
            self.impl, self.name, self.qual = 7, 6, 2
            self.code_regs = {1, 5, 12, 13, 14, 15}
            self.blob_base, self.blob_name = 6, 2
            self.call_gap = _SITE_CALL_GAP


def _find_sites(binary: _Binary, refs, calls, regs: _ArgRegs):
    """Function-creation sites: lea impl into arg0, then a call."""
    call_addrs = [c[0] for c in calls]
    load_refs = [r for r in refs if r[2] == "load"]
    load_addrs = [r[0] for r in load_refs]
    sites = []
    for insn, target, kind, reg in refs:
        if kind != "lea" or reg != regs.impl:
            continue
        if binary.func_start_set:
            if target not in binary.func_start_set:
                continue
        elif not binary.in_code(target):
            continue
        k = bisect.bisect_right(call_addrs, insn)
        if k >= len(calls) or calls[k][0] > insn + regs.call_gap:
            continue
        call_insn, callee = calls[k]
        lo = bisect.bisect_left(load_addrs, call_insn - _SITE_WINDOW)
        hi = bisect.bisect_left(load_addrs, call_insn)
        loads = load_refs[lo:hi]
        container = binary.containing_function(insn)
        sites.append({
            "insn": insn, "impl": target, "call": call_insn,
            "callee": callee, "loads": loads,
            "container": int(container["address"]) if container else None,
        })
        if len(sites) >= _MAX_SITES:
            break
    return sites


# ---------------------------------------------------------- function table

def _pointer_slots(binary: _Binary):
    """Map slot address -> pointer value from relocations + raw data."""
    ptr = binary.ptr
    slots = {}
    scanned = 0
    # Raw pointers in file-backed data sections.  A huge plain
    # .data (standalone constants payload) is skipped: a pointer
    # table there would be covered by relocations on PIE ELF, and
    # PE/Mach-O tables live in .rdata/__const-sized sections.
    text_lo = min((lo for lo, _hi in binary._code_ranges), default=0)
    text_hi = max((hi for _lo, hi in binary._code_ranges), default=0)
    for sec in binary.data_sections:
        name = binary._sec_name(sec)
        if "bss" in name.lower() or "common" in name.lower():
            continue
        sec_size = int(sec.get("size") or 0)
        if sec_size > 2 * 1024 * 1024 and name in (".data", "__data"):
            continue
        size = min(sec_size, _MAX_DATA_SCAN - scanned)
        if size <= 0:
            continue
        scanned += size
        off = int(sec.get("offset") or 0)
        base = int(sec.get("address") or 0)
        blob = binary.data[off:off + size]
        values = array.array("Q" if ptr == 8 else "I")
        values.frombytes(blob[:len(blob) - len(blob) % ptr])
        if struct.pack("=H", 1) != struct.pack("<H", 1):
            values.byteswap()
        for i, value in enumerate(values):
            if value == 0 or text_lo <= value < text_hi \
                    or text_lo <= value + binary.image_base < text_hi:
                if value == 0 or binary.in_code(value) \
                        or binary.in_code(value + binary.image_base):
                    slots[base + i * ptr] = value
    # ELF relocations override raw values (RELATIVE addend is the
    # pointer; the file slot itself is often zero or the same value).
    if str(binary.fmt.get("format") or "") == "ELF":
        relative = _ELF_RELATIVE.get(binary.arch)
        for sec in binary.sections:
            name = binary._sec_name(sec)
            is_rela = name.startswith(".rela")
            is_rel = name.startswith(".rel.") or name == ".rel"
            if not (is_rela or is_rel):
                continue
            entsize = (24 if binary.bits == 64 else 12) if is_rela \
                else (16 if binary.bits == 64 else 8)
            count = min(int(sec.get("size") or 0) // entsize, 500_000)
            off = int(sec.get("offset") or 0)
            for i in range(count):
                entry = off + i * entsize
                if entry + entsize > len(binary.data):
                    break
                if binary.bits == 64:
                    r_offset, r_info = struct.unpack_from(
                        "<QQ", binary.data, entry)
                    r_type = r_info & 0xFFFFFFFF
                    addend = struct.unpack_from(
                        "<q", binary.data, entry + 16)[0] if is_rela else 0
                else:
                    r_offset, r_info = struct.unpack_from(
                        "<II", binary.data, entry)
                    r_type = r_info & 0xFF
                    addend = struct.unpack_from(
                        "<i", binary.data, entry + 8)[0] if is_rela else 0
                if relative is not None and r_type != relative:
                    continue
                if not is_rela:
                    slot_off = binary.addr_to_offset(r_offset)
                    if slot_off is None:
                        continue
                    addend = struct.unpack_from(
                        "<Q" if ptr == 8 else "<I",
                        binary.data, slot_off)[0]
                value = addend
                if not binary.in_code(value) \
                        and binary.in_code(value + binary.image_base):
                    value += binary.image_base
                if binary.in_code(value):
                    slots[r_offset] = value
                elif r_offset in slots and slots[r_offset] == 0:
                    pass
    return slots


def _find_tables(binary: _Binary, slots, wanted_lengths):
    """NULL-terminated runs of function pointers of a wanted length."""
    ptr = binary.ptr
    text_slots = sorted(
        addr for addr, value in slots.items()
        if value and binary.in_code(value)
        and (not binary.func_start_set or value in binary.func_start_set))
    runs = []
    run = []
    for addr in text_slots:
        if run and addr == run[-1] + ptr:
            run.append(addr)
        else:
            if run:
                runs.append(run)
            run = [addr]
    if run:
        runs.append(run)
    tables = []
    for run in runs:
        if len(run) not in wanted_lengths:
            continue
        terminator = run[-1] + ptr
        if slots.get(terminator, 0) != 0:
            continue
        if run[0] - ptr in slots and slots[run[0] - ptr] \
                and binary.in_code(slots[run[0] - ptr]):
            continue
        values = [slots[a] for a in run]
        if len(set(values)) != len(values):
            continue
        tables.append({"addr": run[0], "entries": values})
    return tables


# ---------------------------------------------------------------- symbols

_IMPL_SEG_RE = re.compile(r"^(function|genobj|coroutine|genexpr|class)"
                          r"__\d+_(.+)$")


def _parse_impl_symbol(name: str):
    """Parse impl_<module>$$$function__N_<name> style symbols."""
    clean = name[1:] if name.startswith("_") else name
    if not clean.startswith("impl_"):
        return None
    parts = clean[5:].split("$$$")
    if len(parts) < 2:
        return None
    module = parts[0]
    path = []
    context = False
    for part in parts[1:]:
        m = _IMPL_SEG_RE.match(part)
        if not m:
            return None
        if m.group(1) in ("genobj", "coroutine", "genexpr"):
            context = True
        path.append(m.group(2))
    return {"module": module, "path": path, "context": context}


def _symbol_evidence(binary: _Binary, module_name: str, records):
    """Return (per-record symbol impls, module symbol info)."""
    per_record = defaultdict(list)
    info = {"mod_consts": None, "function_table": None,
            "module_code": None, "pyinit": None}
    for sym in binary.symbols:
        name = str(sym.get("name") or "")
        addr = int(sym.get("address") or 0)
        if not name or not addr:
            continue
        clean = name[1:] if name.startswith("_") else name
        if clean == "mod_consts":
            info["mod_consts"] = addr
        elif clean.startswith("function_table_"):
            info["function_table"] = addr
        elif clean.startswith("module_code_"):
            info["module_code"] = addr
        elif clean.startswith("PyInit_"):
            info["pyinit"] = addr
        parsed = _parse_impl_symbol(name)
        if not parsed:
            continue
        for idx, rec in records:
            if _rec_field(rec, "kind") not in ("function", "genexpr"):
                continue
            if parsed["path"][-1] != _rec_field(rec, "name"):
                continue
            qual = str(_rec_field(rec, "qualname") or "")
            qual_parts = [p for p in re.split(r"\.<locals>\.|\.", qual)
                          if p]
            # Nested path must be a suffix of the qualname path;
            # methods carry only their own name in the symbol.
            if len(parsed["path"]) > 1 and \
                    qual_parts[-len(parsed["path"]):] != parsed["path"]:
                continue
            per_record[idx].append((addr, name, parsed["context"]))
    return per_record, info


# ------------------------------------------------------------- site match

class _ModuleWork:
    def __init__(self, binary, section, refs, calls, zeros, sites, regs):
        self.binary = binary
        self.section = section
        self.name = str(section.get("name") or "") or "<unnamed>"
        self.constants = list(section.get("constants") or [])
        self.count = int(section.get("count") or len(self.constants))
        self.count = max(self.count, len(self.constants))
        self.records = [(i, c) for i, c in enumerate(self.constants)
                        if _is_code_record(c)][:_MAX_RECORDS]
        self.refs = refs
        self.calls = calls
        self.zeros = zeros
        self.sites = sites
        self.regs = regs
        self.base = None
        self.base_evidence = []
        self.site_assignment = {}   # code_index -> (site, points, parts)
        # Loads by containing function, for self-load evidence.
        self.loads_by_target = defaultdict(list)
        self.ref_targets = Counter()
        self.lea_targets = Counter()
        for insn, target, kind, reg in refs:
            if kind == "load":
                self.loads_by_target[target].append(insn)
            if kind in ("load", "store", "cmp"):
                self.ref_targets[target] += 1
            if kind == "lea":
                self.lea_targets[target] += 1
        self.zeros_by_reg = defaultdict(list)
        for z_insn, z_reg in zeros:
            self.zeros_by_reg[z_reg].append(z_insn)
        self._slots_by_function = None

    # -- slot helpers -------------------------------------------------
    def slot_index(self, base, target):
        delta = target - base
        if delta < 0 or delta % self.binary.ptr:
            return None
        idx = delta // self.binary.ptr
        return idx if 0 <= idx < self.count else None

    def const_str(self, idx):
        if idx is None or idx >= len(self.constants):
            return None
        value = self.constants[idx]
        return value if isinstance(value, str) else None

    # -- site matching ------------------------------------------------
    def _site_match(self, base, site, idx, rec):
        """Score one creation site against one record at a base."""
        regs = self.regs
        name = str(_rec_field(rec, "name") or "")
        qual = str(_rec_field(rec, "qualname") or "")
        kind = _rec_field(rec, "kind")
        last_by_reg = {}
        code_load = False
        qual_load_idx = None
        for insn, target, _kind, reg in site["loads"]:
            sidx = self.slot_index(base, target)
            last_by_reg[reg] = (insn, sidx, target)
            if sidx == idx and reg in regs.code_regs:
                code_load = True
            if sidx == idx and reg == regs.name:
                # Helper-call argument (USE_CODE_OBJECT) or, for
                # genexpr creation, the code object itself.
                code_load = True
        points = 0
        parts = []
        name_entry = last_by_reg.get(regs.name)
        name_idx = name_entry[1] if name_entry else None
        if name_idx is not None and self.const_str(name_idx) == name \
                and name:
            points += 3
            parts.append("name slot %d" % name_idx)
        elif kind == "genexpr" and name_idx == idx:
            points += 3
            parts.append("code slot %d in name register" % idx)
        qual_entry = last_by_reg.get(regs.qual)
        qual_idx = qual_entry[1] if qual_entry else None
        zeroed = False
        if qual_entry is not None:
            zlist = self.zeros_by_reg.get(regs.qual, [])
            k = bisect.bisect_right(zlist, qual_entry[0])
            zeroed = k < len(zlist) and zlist[k] < site["call"]
        if qual_idx is not None and self.const_str(qual_idx) == qual \
                and qual:
            points += 3
            parts.append("qualname slot %d" % qual_idx)
        elif zeroed and qual == name:
            points += 2
            parts.append("qualname register zeroed (qualname == name)")
        if code_load:
            points += 4
            parts.append("code slot %d" % idx)
        # A name-register load of a *different* in-range string is
        # evidence against this record (it is another function's
        # creation site), unless qualname+code both match.
        if name_idx is not None and name_idx != idx \
                and self.const_str(name_idx) is not None \
                and self.const_str(name_idx) != name \
                and points < 7:
            points -= 4
        return points, parts

    def _assign_sites(self, base):
        """Greedy unique site->record assignment at a candidate base."""
        pairs = []
        for site in self.sites:
            for idx, rec in self.records:
                if _rec_field(rec, "kind") not in ("function", "genexpr"):
                    continue
                points, parts = self._site_match(base, site, idx, rec)
                if points >= 4 and len(parts) >= 2:
                    pairs.append((points, site["insn"], idx, site, parts))
                elif points >= 4 and parts:
                    # Code-slot-only match (genexpr creation): accept
                    # only when the site impl itself loads that slot,
                    # which separates it from coincidental windows.
                    target = base + idx * self.binary.ptr
                    if any(self.binary.containing_function(insn)
                           is not None
                           and int(self.binary.containing_function(
                               insn)["address"]) == site["impl"]
                           for insn in self.loads_by_target.get(
                               target, [])):
                        pairs.append((points, site["insn"], idx,
                                      site, parts))
        pairs.sort(key=lambda p: (-p[0], p[1], p[2]))
        assignment = {}
        used_sites = set()
        for points, _insn, idx, site, parts in pairs:
            if idx in assignment or site["insn"] in used_sites:
                continue
            assignment[idx] = (site, points, parts)
            used_sites.add(site["insn"])
        return assignment

    # -- base candidates ----------------------------------------------
    def _blob_pattern_bases(self):
        """loadConstantsBlob(tstate, &mod_consts, "<module>") sites."""
        regs = self.regs
        found = {}
        base_leas = [(i, t) for i, t, k, r in self.refs
                     if k == "lea" and r == regs.blob_base
                     and self.binary.in_writable(t)]
        name_leas = []
        string_cache = {}
        for insn, target, kind, reg in self.refs:
            if kind != "lea" or reg != regs.blob_name:
                continue
            if target not in string_cache:
                string_cache[target] = self.binary.read_cstring(target)
            if string_cache[target] == self.name:
                name_leas.append(insn)
        if not base_leas or not name_leas:
            return found
        call_addrs = [c[0] for c in self.calls]
        base_insns = [i for i, _t in base_leas]
        for name_insn in name_leas:
            lo = bisect.bisect_left(base_insns, name_insn - 0x30)
            hi = bisect.bisect_right(base_insns, name_insn + 0x30)
            for insn, target in base_leas[lo:hi]:
                k = bisect.bisect_right(call_addrs,
                                        max(insn, name_insn))
                if k < len(self.calls) \
                        and self.calls[k][0] <= max(insn, name_insn) + 0x30:
                    found[target] = (
                        "loadConstantsBlob pattern at 0x%x: lea "
                        "&mod_consts into arg2, lea %r into arg3, "
                        "call 0x%x" % (insn, self.name,
                                       self.calls[k][1]))
        return found

    def _candidate_bases(self, blob_bases, symbol_info):
        binary = self.binary
        votes = Counter()
        name_indices = defaultdict(list)
        qual_indices = defaultdict(list)
        code_indices = []
        for idx, rec in self.records:
            if _rec_field(rec, "kind") in ("function", "genexpr"):
                name_indices[str(_rec_field(rec, "name") or "")].append(idx)
                qual_indices[str(_rec_field(rec, "qualname")
                                 or "")].append(idx)
                code_indices.append(idx)
        str_index = {}
        for i, value in enumerate(self.constants):
            if isinstance(value, str):
                str_index.setdefault(value, []).append(i)
        for site in self.sites:
            last_by_reg = {}
            for insn, target, _kind, reg in site["loads"]:
                last_by_reg[reg] = target
                if reg in self.regs.code_regs or reg == self.regs.name:
                    for idx in code_indices:
                        votes[target - idx * binary.ptr] += 1
            name_target = last_by_reg.get(self.regs.name)
            if name_target is not None:
                for func_name, _idxs in name_indices.items():
                    for sidx in str_index.get(func_name, []):
                        votes[name_target - sidx * binary.ptr] += 3
            qual_target = last_by_reg.get(self.regs.qual)
            if qual_target is not None:
                for qual, _idxs in qual_indices.items():
                    for sidx in str_index.get(qual, []):
                        votes[qual_target - sidx * binary.ptr] += 3
        candidates = set(blob_bases)
        if symbol_info.get("mod_consts"):
            candidates.add(symbol_info["mod_consts"])
        for base, _count in votes.most_common(24):
            candidates.add(base)
        # Lea targets into writable data (cluster fallback), only
        # the blob-base argument register to stay bounded.
        for insn, target, kind, reg in self.refs:
            if kind == "lea" and reg == self.regs.blob_base \
                    and binary.in_writable(target):
                candidates.add(target)
        return [b for b in candidates
                if b > 0 and b % binary.ptr == 0
                and binary.in_writable(b, self.count * binary.ptr)]

    def _score_base(self, base, blob_bases, symbol_info):
        assignment = self._assign_sites(base)
        site_score = sum(p for _s, p, _parts in assignment.values())
        # Cluster: distinct referenced slots in the window.
        distinct = set()
        code_hit = set()
        code_set = {idx for idx, _r in self.records}
        for target in self.ref_targets:
            sidx = self.slot_index(base, target)
            if sidx is not None:
                distinct.add(sidx)
                if sidx in code_set:
                    code_hit.add(sidx)
        lea_base = self.lea_targets.get(base, 0)
        score = site_score * 10 + len(distinct) + len(code_hit) * 4 \
            + min(lea_base, 4) * 5
        evidence = []
        if base in blob_bases:
            score += 100000
            evidence.append(blob_bases[base])
        if symbol_info.get("mod_consts") == base:
            score += 50000
            evidence.append("symbol 'mod_consts' at 0x%x" % base)
        evidence.append(
            "reference cluster: %d/%d slots referenced, %d/%d code "
            "slots referenced, %d lea of base"
            % (len(distinct), self.count, len(code_hit),
               len(self.records), lea_base))
        if assignment:
            evidence.append(
                "%d function-creation sites match name/qualname/code "
                "slots at this base" % len(assignment))
        return score, assignment, evidence, len(distinct)

    def resolve_base(self, symbol_info, unknowns):
        blob_bases = self._blob_pattern_bases()
        if blob_bases:
            # The blob pattern pins the base; only symbol agreement
            # is worth scoring alongside it.
            candidates = [b for b in set(blob_bases)
                          | ({symbol_info["mod_consts"]}
                             if symbol_info.get("mod_consts") else set())
                          if self.binary.in_writable(
                              b, self.count * self.binary.ptr)]
        else:
            candidates = self._candidate_bases(blob_bases, symbol_info)
        if not candidates:
            unknowns.append(
                "%s: mod_consts_not_found: no writable array candidate "
                "for %d constants" % (self.name, self.count))
            return
        scored = []
        for base in candidates:
            score, assignment, evidence, distinct = self._score_base(
                base, blob_bases, symbol_info)
            scored.append((score, base, assignment, evidence, distinct))
        scored.sort(key=lambda item: (-item[0], item[1]))
        best = scored[0]
        threshold_ok = best[0] >= 50000 or len(best[2]) >= 1 \
            or best[4] >= min(self.count, 8)
        if not threshold_ok:
            unknowns.append(
                "%s: mod_consts_not_found: best candidate 0x%x has "
                "only %d referenced slots and no matching creation "
                "site" % (self.name, best[1], best[4]))
            return
        if len(scored) > 1 and scored[1][0] >= best[0] - 4 \
                and best[0] < 50000:
            unknowns.append(
                "%s: mod_consts_ambiguous: candidates 0x%x (score %d) "
                "and 0x%x (score %d) cannot be separated"
                % (self.name, best[1], best[0], scored[1][1],
                   scored[1][0]))
            return
        self.base = best[1]
        self.site_assignment = best[2]
        self.base_evidence = best[3]

    # -- loaders --------------------------------------------------------
    def code_loaders(self, idx):
        """Containing functions that load mod_consts[idx], with counts."""
        if self.base is None:
            return Counter()
        target = self.base + idx * self.binary.ptr
        counter = Counter()
        for insn in self.loads_by_target.get(target, []):
            func = self.binary.containing_function(insn)
            if func is not None:
                counter[int(func["address"])] += 1
        return counter

    def distinct_slots_loaded(self, func_addr):
        """How many distinct mod_consts slots a function loads."""
        if self.base is None:
            return 0
        if self._slots_by_function is None:
            per_function = defaultdict(set)
            for insn, target, kind, _reg in self.refs:
                if kind != "load":
                    continue
                sidx = self.slot_index(self.base, target)
                if sidx is None:
                    continue
                func = self.binary.containing_function(insn)
                if func is not None:
                    per_function[int(func["address"])].add(sidx)
            self._slots_by_function = per_function
        return len(self._slots_by_function.get(func_addr, ()))

    def lea_base_containers(self):
        """Native functions containing a lea of the mod_consts base."""
        if self.base is None:
            return set()
        out = set()
        for insn, target, kind, _reg in self.refs:
            if kind == "lea" and target == self.base:
                func = self.binary.containing_function(insn)
                if func is not None:
                    out.add(int(func["address"]))
        return out


def _confidence(points, corroborations):
    if points >= 7 and corroborations >= 1:
        return "high"
    if points >= 7:
        return "high"
    if points >= 4:
        return "medium"
    return "low"


def attribute_functions(data: bytes, fmt: dict, native_info: dict,
                        constants_sections: list) -> dict:
    """Attribute native functions to code records, with evidence.

    ``constants_sections`` is the ``sections`` list from
    ``constants.locate_and_parse`` (a whole result dict is also
    accepted).  See the module docstring for the evidence model and
    the result shape.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    data = bytes(data)
    if isinstance(constants_sections, dict):
        constants_sections = constants_sections.get("sections") or []
    sections = [s for s in (constants_sections or [])
                if isinstance(s, dict)][:_MAX_MODULES]
    binary = _Binary(data, fmt or {}, native_info or {})
    unknowns = []

    module_sections = []
    for sec in sections:
        constants = sec.get("constants") or []
        if any(_is_code_record(c) for c in constants):
            module_sections.append(sec)
    if not module_sections:
        return {"available": False,
                "reason": "no constants section contains code records",
                "modules": {}, "unknowns": ["no_code_records"]}

    if binary.arch == "x86_64":
        refs, calls, zeros = _scan_x86_64(binary)
    elif binary.arch == "arm64":
        refs, calls, zeros = _scan_arm64(binary)
    else:
        refs, calls, zeros = [], [], []
        unknowns.append(
            "unsupported_arch_for_ref_scan: %s (symbol/table "
            "evidence only)" % binary.arch)
    regs = _ArgRegs(binary)
    sites = _find_sites(binary, refs, calls, regs) if refs else []

    # Function tables for every wanted length, resolved per module.
    works = [_ModuleWork(binary, sec, refs, calls, zeros, sites, regs)
             for sec in module_sections]
    wanted = {sum(1 for _i, r in w.records
                  if _rec_field(r, "kind") == "function")
              for w in works}
    wanted.discard(0)
    slots = _pointer_slots(binary) if wanted else {}
    tables = _find_tables(binary, slots, wanted) if wanted else []

    modules = {}
    total_attributed = 0
    total_records = 0
    for work in works:
        symbol_per_record, symbol_info = _symbol_evidence(
            binary, work.name, work.records)
        work.resolve_base(symbol_info, unknowns)

        func_records = [(i, r) for i, r in work.records
                        if _rec_field(r, "kind") == "function"]
        # --- function table assignment
        table = None
        table_evidence = []
        if symbol_info.get("function_table"):
            taddr = symbol_info["function_table"]
            entries = []
            for k in range(len(func_records) + 1):
                value = slots.get(taddr + k * binary.ptr, 0)
                if not value:
                    break
                entries.append(value)
            if entries:
                table = {"addr": taddr, "entries": entries}
                table_evidence.append(
                    "symbol 'function_table_*' at 0x%x with %d entries"
                    % (taddr, len(entries)))
        if table is None and func_records:
            candidates = [t for t in tables
                          if len(t["entries"]) == len(func_records)]
            site_impls = {s["impl"] for s, _p, _parts
                          in work.site_assignment.values()}
            overlapping = [t for t in candidates
                           if site_impls
                           and len(set(t["entries"]) & site_impls)
                           >= max(1, len(site_impls) // 2)]
            if len(overlapping) == 1:
                table = overlapping[0]
                table_evidence.append(
                    "NULL-terminated run of %d function pointers at "
                    "0x%x overlapping creation-site impls"
                    % (len(table["entries"]), table["addr"]))
            elif len(candidates) == 1 and len(works) == 1:
                table = candidates[0]
                table_evidence.append(
                    "only NULL-terminated run of %d function pointers "
                    "at 0x%x" % (len(table["entries"]), table["addr"]))
            elif candidates:
                unknowns.append(
                    "%s: function_table_ambiguous: %d runs of %d "
                    "function pointers, none corroborated"
                    % (work.name, len(candidates), len(func_records)))
            else:
                unknowns.append(
                    "%s: function_table_not_found: no NULL-terminated "
                    "run of %d function pointers in data/relocations"
                    % (work.name, len(func_records)))
        table_entries = table["entries"] if table else []
        table_set = set(table_entries)

        # --- module container (for module/class records + exclusion)
        module_record = next(
            ((i, r) for i, r in work.records
             if _rec_field(r, "kind") == "module"), None)
        site_containers = Counter(
            s["container"] for s, _p, _parts
            in work.site_assignment.values() if s["container"])
        module_container = None
        module_evidence = []
        if module_record is not None:
            midx = module_record[0]
            loaders = work.code_loaders(midx)
            scored = []
            for addr, count in loaders.items():
                score = count * 2
                ev = ["loads module code slot %d x%d" % (midx, count)]
                if site_containers.get(addr):
                    score += 10 + site_containers[addr]
                    ev.append("contains %d function-creation sites "
                              "for this module"
                              % site_containers[addr])
                if symbol_info.get("module_code") == addr:
                    score += 100
                    ev.append("symbol 'module_code_*'")
                if addr in work.lea_base_containers():
                    score += 3
                    ev.append("also contains lea &mod_consts "
                              "(constants init inlined here)")
                scored.append((score, addr, ev))
            if symbol_info.get("module_code") \
                    and symbol_info["module_code"] not in loaders:
                scored.append((100, symbol_info["module_code"],
                               ["symbol 'module_code_*'"]))
            scored.sort(key=lambda item: (-item[0], item[1]))
            if scored and (len(scored) == 1
                           or scored[0][0] > scored[1][0]):
                module_container = scored[0][1]
                module_evidence = scored[0][2]
            elif scored:
                unknowns.append(
                    "%s:<module>: module_body_ambiguous: loaders %s"
                    % (work.name,
                       ", ".join("0x%x" % a for _s, a, _e in scored)))
            else:
                unknowns.append(
                    "%s:<module>: module_body_not_found: no native "
                    "function loads module code slot %d"
                    % (work.name, midx))

        # --- per-record attribution
        functions_out = []
        claimed = {}  # impl_addr -> (code_index, confidence)
        pending = []
        for idx, rec in work.records:
            total_records += 1
            kind = str(_rec_field(rec, "kind") or "function")
            code_kind = str(_rec_field(rec, "code_kind") or "normal")
            qual = str(_rec_field(rec, "qualname") or "")
            name = str(_rec_field(rec, "name") or "")
            evidence = []
            impl = None
            outer_impl = None
            points = 0
            corroborations = 0

            if kind == "module":
                if module_container is not None:
                    impl = module_container
                    evidence.extend(module_evidence)
                    inlined = any("inlined" in e
                                  for e in module_evidence) \
                        or site_containers.get(impl, 0) > 0
                    if inlined and not any(
                            "symbol" in e for e in module_evidence):
                        evidence.append(
                            "module body shares this native function "
                            "with inlined init/creation code; "
                            "boundaries are the containing function")
                        points = 4
                    else:
                        points = 8
                    corroborations = 1
                pending.append((idx, rec, impl, outer_impl, points,
                                corroborations, evidence))
                continue

            if kind == "class":
                loaders = work.code_loaders(idx)
                separate = [a for a in loaders
                            if a != module_container]
                if len(separate) == 1 and not loaders.get(
                        module_container):
                    impl = separate[0]
                    points = 4
                    evidence.append(
                        "loads class code slot %d x%d in a function "
                        "separate from the module body"
                        % (idx, loaders[impl]))
                elif loaders:
                    unknowns.append(
                        "%s:%s: inline_class_body: class code slot %d "
                        "loaded only inside %s; no separate impl"
                        % (work.name, qual, idx,
                           ", ".join("0x%x" % a for a in loaders)))
                else:
                    unknowns.append(
                        "%s:%s: class_body_not_found: no loader of "
                        "class code slot %d" % (work.name, qual, idx))
                pending.append((idx, rec, impl, outer_impl, points,
                                corroborations, evidence))
                continue

            # function / genexpr
            site_entry = work.site_assignment.get(idx)
            if site_entry is not None:
                site, site_points, parts = site_entry
                impl = site["impl"]
                points = max(points, site_points)
                evidence.append(
                    "creation site at 0x%x (call 0x%x): lea impl "
                    "0x%x, %s" % (site["insn"], site["callee"], impl,
                                  ", ".join(parts)))
            loaders = work.code_loaders(idx)
            # Self-load candidates: exclude the module container and
            # creation-site containers (their load is the site's),
            # and constants check/init functions loading most slots.
            site_container_set = {
                s["container"] for s, _p, _parts
                in work.site_assignment.values() if s["container"]}
            self_candidates = {}
            for addr, count in loaders.items():
                if addr == module_container:
                    continue
                if addr in site_container_set and addr != impl:
                    continue
                if work.count >= 16 and work.distinct_slots_loaded(
                        addr) >= max(16, work.count * 3 // 5):
                    continue
                self_candidates[addr] = count
            is_context_kind = kind == "genexpr" or code_kind in (
                "generator", "coroutine", "asyncgen")
            context_candidates = {
                a: c for a, c in self_candidates.items() if a != impl}
            if is_context_kind and impl is not None \
                    and context_candidates and (
                        max(context_candidates.values())
                        > self_candidates.get(impl, 0)):
                ranked = sorted(context_candidates.items(),
                                key=lambda kv: (-kv[1], kv[0]))
                outer_impl = impl
                impl = ranked[0][0]
                corroborations += 1
                evidence.append(
                    "%s context function 0x%x loads code slot %d "
                    "x%d (Python body); outer impl 0x%x from "
                    "creation site"
                    % (code_kind if kind != "genexpr" else "genexpr",
                       impl, idx, ranked[0][1], outer_impl))
                points = max(points, 7)
            elif impl is not None and impl in self_candidates:
                corroborations += 1
                evidence.append(
                    "impl loads its own code slot %d x%d"
                    % (idx, self_candidates[impl]))
            elif is_context_kind and self_candidates:
                # Body lives in a context function; creation site
                # named the outer impl (if any).
                ranked = sorted(self_candidates.items(),
                                key=lambda kv: (-kv[1], kv[0]))
                if len(ranked) == 1 or ranked[0][1] > ranked[1][1] \
                        or impl is not None:
                    context_impl = ranked[0][0]
                    if context_impl != impl:
                        outer_impl = impl
                        impl = context_impl
                        corroborations += 1
                        evidence.append(
                            "%s context function 0x%x loads code "
                            "slot %d x%d (Python body); outer impl "
                            "%s" % (code_kind if kind != "genexpr"
                                    else "genexpr", impl, idx,
                                    ranked[0][1],
                                    "0x%x" % outer_impl
                                    if outer_impl else "not found"))
                        points = max(points, 7 if outer_impl else 4)
            elif impl is None and self_candidates:
                ranked = sorted(self_candidates.items(),
                                key=lambda kv: (-kv[1], kv[0]))
                if len(ranked) == 1 or ranked[0][1] > ranked[1][1]:
                    impl = ranked[0][0]
                    points = max(points, 4)
                    evidence.append(
                        "only native function loading code slot %d "
                        "(x%d) outside creation sites / module body"
                        % (idx, ranked[0][1]))
                else:
                    unknowns.append(
                        "%s:%s: conflicting_code_slot_loaders: %s"
                        % (work.name, qual,
                           ", ".join("0x%x x%d" % kv
                                     for kv in ranked)))
            elif impl is not None and self_candidates:
                others = [a for a in self_candidates if a != impl]
                if others:
                    evidence.append(
                        "note: code slot also loaded in %s (possible "
                        "clone/inlined copy)"
                        % ", ".join("0x%x" % a for a in others))
            # Symbol evidence.
            for sym_addr, sym_name, sym_context in \
                    symbol_per_record.get(idx, []):
                if impl is None:
                    impl = sym_addr
                    points = max(points, 4)
                    evidence.append("symbol %r" % sym_name)
                elif sym_addr == impl or sym_addr == outer_impl:
                    corroborations += 1
                    evidence.append("symbol %r agrees" % sym_name)
                else:
                    evidence.append(
                        "note: symbol %r at 0x%x differs from "
                        "site impl" % (sym_name, sym_addr))
            # Table evidence.
            if impl is not None and (impl in table_set
                                     or outer_impl in table_set):
                corroborations += 1
                evidence.append("impl is in function_table at 0x%x"
                                % table["addr"])
            pending.append((idx, rec, impl, outer_impl, points,
                            corroborations, evidence))

        # Table-position fallback for records still unattributed, only
        # by elimination when the remaining entries/records line up.
        unattributed = [p for p in pending
                        if p[2] is None
                        and _rec_field(p[1], "kind") == "function"]
        if table_entries and unattributed:
            used = {p[2] for p in pending if p[2]} | {
                p[3] for p in pending if p[3]}
            remaining_entries = [e for e in table_entries
                                 if e not in used]
            if len(remaining_entries) == len(unattributed):
                by_position = {}
                func_order = [i for i, _r in func_records]
                for pos, entry in enumerate(table_entries):
                    if pos < len(func_order):
                        by_position[func_order[pos]] = entry
                new_pending = []
                for item in pending:
                    idx, rec, impl, outer, points, corr, ev = item
                    if impl is None and idx in by_position \
                            and by_position[idx] in remaining_entries:
                        impl = by_position[idx]
                        points = max(points, 2)
                        ev = ev + [
                            "function_table position %d by "
                            "elimination (order is not constants "
                            "order in general)"
                            % table_entries.index(impl)]
                    new_pending.append((idx, rec, impl, outer, points,
                                        corr, ev))
                pending = new_pending

        for idx, rec, impl, outer_impl, points, corr, evidence in pending:
            kind = str(_rec_field(rec, "kind") or "function")
            qual = str(_rec_field(rec, "qualname") or "")
            if impl is None:
                if kind in ("function", "genexpr"):
                    unknowns.append(
                        "%s:%s: no_attribution_evidence: no creation "
                        "site, code-slot loader, symbol or table entry"
                        % (work.name, qual))
                continue
            confidence = _confidence(points, corr)
            if impl in claimed and kind != "module":
                other_idx, other_conf = claimed[impl]
                if other_conf == "high" and confidence != "high":
                    unknowns.append(
                        "%s:%s: conflicting_impl_claim: 0x%x already "
                        "attributed to code_index %d with high "
                        "confidence" % (work.name, qual, impl,
                                        other_idx))
                    continue
                if confidence == "high" and other_conf == "high":
                    unknowns.append(
                        "%s:%s: conflicting_impl_claim: 0x%x also "
                        "claimed by code_index %d"
                        % (work.name, qual, impl, other_idx))
                    continue
            claimed[impl] = (idx, confidence)
            entry = {
                "qualname": qual,
                "name": str(_rec_field(rec, "name") or ""),
                "kind": kind,
                "code_index": idx,
                "impl_addr": impl,
                "impl_offset": binary.addr_to_offset(impl),
                "impl_size": binary.function_size(impl),
                "confidence": confidence,
                "evidence": evidence,
            }
            if outer_impl:
                entry["outer_impl_addr"] = outer_impl
            functions_out.append(entry)
            total_attributed += 1

        functions_out.sort(key=lambda e: e["code_index"])
        modules[work.name] = {
            "mod_consts_addr": work.base,
            "mod_consts_evidence": work.base_evidence,
            "function_table_addr": table["addr"] if table else None,
            "function_table_evidence": table_evidence,
            "functions": functions_out,
        }

    available = total_attributed > 0
    reason = ("%d/%d code records attributed across %d module(s)"
              % (total_attributed, total_records, len(modules))) \
        if available else \
        "no code record could be attributed with evidence"
    return {"available": available, "reason": reason,
            "modules": modules, "unknowns": unknowns}
