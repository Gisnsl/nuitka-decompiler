"""Native binary structure analysis: ELF, PE and Mach-O.

Pure stdlib, written from the format specifications.  Everything is
bounded (symbol / section / string / function / relocation counts and
scan sizes) so malformed or hostile input degrades to a partial result
instead of a hang or a crash.

Result shape::

    {
      "symbols":   [{"name", "address", "size", "kind"}],
      "functions": [{"name", "address", "size", "source"}],
      "imports":   [str],
      "exports":   [str],
      "sections":  [{"name", "address", "size", "offset"}],
      "strings":   [{"address", "value"}],
      # extras used by the lifting / constants stages:
      "plt":       {address: imported_name},   # callable stubs
      "iat":       {address: imported_name},   # GOT/IAT slots
      "entry":     int,
      "image_base": int,
      "arch": str, "arch_canonical": str, "bits": int,
      "relocations": [{"address", "type", "type_name", "symbol"}],
      "constants_blob": candidate dict or None,
      "constants_blob_candidates": [candidate, ...],
      "needed_libraries": [str],       # ELF DT_NEEDED / Mach-O dylibs
      "import_dlls": [str],            # PE
      "export_forwarders": {name: target},   # PE
      "resources": [...],              # PE resource leaves
      "overlay": {"offset", "size"} or None,
      "interpreter": str or None,      # ELF PT_INTERP
    }

A constants-blob *candidate* is ``{"offset", "address", "size",
"method", "evidence"}``: a location claim with its proof (symbol
table entry, section scan, resource leaf).  Exact validation is the
constants parser's job; it only accepts a candidate whose section
chain decodes exactly, so a look-alike ``.bytecode`` string in code
can never become recovered constants.

Function discovery, in order of authority: defined FUNC symbols, then
unwind metadata (ELF ``.eh_frame`` FDEs, ELF ``.ARM.exidx``, PE
``.pdata`` runtime functions, Mach-O ``LC_FUNCTION_STARTS`` and the
export trie).  ``source`` names which one produced each entry;
nothing is invented.  ELF analysis works from program headers +
``PT_DYNAMIC`` when section headers are absent (stripped to the
bone), not only from the section table.
"""

from __future__ import annotations

import re
import struct

__all__ = ["analyze_native"]

_MAX_SECTIONS = 512
_MAX_SYMBOLS = 200_000
_MAX_FUNCTIONS = 100_000
_MAX_STRINGS = 20_000
_MAX_STRING_LEN = 512
_MIN_STRING_LEN = 4
_MAX_SCAN = 256 * 1024 * 1024
_MAX_RELOCS = 200_000
_BLOB_MARKER = b".bytecode\x00"
_BLOB_SYMBOL_NAMES = ("constant_bin_data", "_constant_bin_data")

_STRING_RE = re.compile(rb"[\x09\x20-\x7e\x80-\xff]{%d,}" % _MIN_STRING_LEN)

_CANONICAL = {"arm64": "aarch64", "arm64ec": "aarch64",
              "arm64x": "aarch64", "arm": "arm32", "armv7": "arm32",
              "thumb": "arm32"}


def _empty() -> dict:
    return {"symbols": [], "functions": [], "imports": [], "exports": [],
            "sections": [], "strings": [], "plt": {}, "iat": {},
            "entry": 0, "image_base": 0, "arch": "unknown",
            "arch_canonical": "unknown", "bits": 0, "relocations": [],
            "constants_blob": None, "constants_blob_candidates": [],
            "needed_libraries": [], "import_dlls": [],
            "export_forwarders": {}, "resources": [], "overlay": None,
            "interpreter": None}


def _cstr(data: bytes, off: int, limit: int | None = None) -> str:
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off)
    if end < 0:
        end = len(data)
    if limit is not None:
        end = min(end, off + limit)
    return data[off:end].decode("utf-8", "replace")


def _u(data: bytes, off: int, size: int, e: str) -> int:
    return int.from_bytes(data[off:off + size],
                          "little" if e == "<" else "big")


def _s(data: bytes, off: int, size: int, e: str) -> int:
    return int.from_bytes(data[off:off + size],
                          "little" if e == "<" else "big", signed=True)


def _addr_to_offset(sections, addr):
    for s in sections or []:
        start, size = s.get("address", 0), s.get("size", 0)
        if size and start <= addr < start + size:
            return s.get("offset", 0) + (addr - start)
    return None


def _extract_strings(data: bytes, sections: list[dict]) -> list[dict]:
    """Printable ASCII / UTF-8 strings from mapped, non-code sections.

    Falls back to scanning the whole file (address = file offset) when
    no usable section table exists.
    """
    out: list[dict] = []
    seen: set[tuple[int, str]] = set()

    def scan(blob: bytes, base_addr: int) -> None:
        for m in _STRING_RE.finditer(blob):
            if len(out) >= _MAX_STRINGS:
                return
            raw = m.group(0)[:_MAX_STRING_LEN]
            try:
                pieces = [(0, raw.decode("utf-8"))]
            except UnicodeDecodeError:
                pieces = [(mm.start(), mm.group(0).decode("ascii"))
                          for mm in re.finditer(
                              rb"[\x09\x20-\x7e]{%d,}" % _MIN_STRING_LEN,
                              raw)]
            for rel, text in pieces:
                if len(out) >= _MAX_STRINGS:
                    return
                text = text.strip("\t ")
                if len(text) < _MIN_STRING_LEN:
                    continue
                if not any(c.isalnum() for c in text):
                    continue
                addr = base_addr + m.start() + rel
                key = (addr, text)
                if key in seen:
                    continue
                seen.add(key)
                out.append({"address": addr, "value": text})

    usable = [s for s in sections
              if s["size"] > 0 and s["offset"] < len(data)
              and not _looks_like_code(s["name"])]
    if usable:
        for s in usable:
            if len(out) >= _MAX_STRINGS:
                break
            start = s["offset"]
            blob = data[start:start + min(s["size"], _MAX_SCAN)]
            scan(blob, s["address"] if s["address"] else start)
    else:
        scan(data[:_MAX_SCAN], 0)
    out.sort(key=lambda s: s["address"])
    return out


def _looks_like_code(name: str) -> bool:
    if name in (".text", "__text", ".plt", ".plt.sec", ".plt.got",
                ".init", ".fini") or name.endswith("__text") \
            or name.endswith("__stubs") or name.endswith("__stub_helper"):
        return True
    return name.startswith((".eh_frame", ".debug", ".zdebug", ".note",
                            ".rela", ".rel.", ".gnu.hash", ".gnu.version",
                            ".symtab", ".dynsym", ".comment", ".shstrtab",
                            "__eh_frame", "__debug", "__unwind_info",
                            ".ARM.exidx", ".ARM.extab", ".pdata",
                            ".xdata", ".reloc"))


def _merge_functions(funcs: list[dict]) -> list[dict]:
    """Dedupe by address, preferring named / larger entries.

    ARM32 Thumb functions carry bit 0 in symbol/export addresses but
    not in unwind metadata; both spellings merge into one entry that
    keeps the Thumb bit (the decoder needs it).
    """
    by_addr: dict[int, dict] = {}
    for f in funcs:
        if f["address"] <= 0:
            continue
        key = f["address"] & ~1
        cur = by_addr.get(key)
        if cur is None:
            by_addr[key] = dict(f)
            continue
        if f["address"] & 1 and not cur["address"] & 1:
            cur["address"] = f["address"]
        if (not cur["name"].startswith("sub_")
                and f["name"].startswith("sub_")):
            pass
        elif f["name"] and not f["name"].startswith("sub_"):
            cur["name"] = f["name"]
            cur["source"] = f["source"]
        if f["size"] > cur["size"]:
            cur["size"] = f["size"]
    out = sorted(by_addr.values(), key=lambda f: f["address"] & ~1)
    for i, f in enumerate(out):
        if f["size"] <= 0 and i + 1 < len(out):
            gap = (out[i + 1]["address"] & ~1) - (f["address"] & ~1)
            if 0 < gap <= 0x100000:
                f["size"] = gap
                if "size-estimated" not in f["source"]:
                    f["source"] += "+size-estimated"
    return out[:_MAX_FUNCTIONS]


def _blob_candidates_from_symbols(symbols, sections):
    out = []
    for s in symbols:
        if s["name"] in _BLOB_SYMBOL_NAMES and s["address"]:
            off = _addr_to_offset(sections, s["address"])
            if off is not None:
                out.append({
                    "offset": off, "address": s["address"],
                    "size": s["size"] or None, "method": "symbol",
                    "evidence": "symbol %s at 0x%x size %d"
                                % (s["name"], s["address"], s["size"])})
    return out


def _blob_candidates_from_sections(data, sections, names, method):
    out = []
    for s in sections:
        if s["name"] not in names:
            continue
        start, size = s["offset"], s["size"]
        if size <= 0 or start >= len(data):
            continue
        pos, guard = start, 0
        while guard < 64:
            guard += 1
            hit = data.find(_BLOB_MARKER, pos,
                            min(len(data), start + size))
            if hit < 0:
                break
            out.append({
                "offset": hit,
                "address": s["address"] + (hit - start) if s["address"]
                else None,
                "size": start + size - hit,
                "size_is_upper_bound": True, "method": method,
                "evidence": "section %s contains '.bytecode' blob "
                            "header at file offset 0x%x"
                            % (s["name"], hit)})
            pos = hit + 1
    return out


def _dedupe_candidates(candidates):
    seen, out = set(), []
    for c in candidates:
        if c["offset"] in seen:
            continue
        seen.add(c["offset"])
        out.append(c)
    return out


# ---------------------------------------------------------------- ELF

_ELF_SHT_SYMTAB = 2
_ELF_SHT_STRTAB = 3
_ELF_SHT_RELA = 4
_ELF_SHT_NOBITS = 8
_ELF_SHT_REL = 9
_ELF_SHT_DYNSYM = 11
_ELF_SHT_ARM_EXIDX = 0x70000001
_ELF_STT_FUNC = 2
_ELF_STT_OBJECT = 1
_ELF_STT_GNU_IFUNC = 10
_ELF_SHN_UNDEF = 0
# Jump-slot relocation type per machine (e_machine).  Only these name
# PLT stubs; GLOB_DAT names data objects and must not become stubs.
_ELF_JUMP_SLOT = {62: 7, 3: 7, 183: 1026, 40: 22, 243: 5, 8: 16, 21: 22}
_ELF_RELOC_NAMES = {
    62: {1: "R_X86_64_64", 2: "R_X86_64_PC32", 6: "R_X86_64_GLOB_DAT",
         7: "R_X86_64_JUMP_SLOT", 8: "R_X86_64_RELATIVE",
         37: "R_X86_64_IRELATIVE"},
    3: {1: "R_386_32", 2: "R_386_PC32", 6: "R_386_GLOB_DAT",
        7: "R_386_JUMP_SLOT", 8: "R_386_RELATIVE"},
    183: {257: "R_AARCH64_ABS64", 275: "R_AARCH64_PREL32",
          1025: "R_AARCH64_GLOB_DAT", 1026: "R_AARCH64_JUMP_SLOT",
          1027: "R_AARCH64_RELATIVE", 1032: "R_AARCH64_IRELATIVE"},
    40: {2: "R_ARM_ABS32", 3: "R_ARM_REL32", 21: "R_ARM_GLOB_DAT",
         22: "R_ARM_JUMP_SLOT", 23: "R_ARM_RELATIVE",
         42: "R_ARM_IRELATIVE"},
}


def _elf_sections(data: bytes, bits: int, e: str) -> list[dict]:
    if bits == 64:
        if len(data) < 64:
            return []
        (e_shoff,) = struct.unpack_from(e + "Q", data, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            e + "HHH", data, 0x3A)
        fmt, sh_size = e + "IIQQQQIIQQ", 64
    else:
        if len(data) < 52:
            return []
        (e_shoff,) = struct.unpack_from(e + "I", data, 0x20)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            e + "HHH", data, 0x2E)
        fmt, sh_size = e + "IIIIIIIIII", 40
    if e_shoff == 0 or e_shentsize < sh_size:
        return []

    def raw_section(i: int):
        off = e_shoff + i * e_shentsize
        if off + sh_size > len(data):
            return None
        return struct.unpack_from(fmt, data, off)

    first = raw_section(0)
    if first is None:
        return []
    if e_shnum == 0:
        e_shnum = first[5]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = first[6]
    e_shnum = min(e_shnum, _MAX_SECTIONS)

    raws = []
    for i in range(e_shnum):
        r = raw_section(i)
        if r is None:
            break
        raws.append(r)

    shstr = b""
    if 0 <= e_shstrndx < len(raws):
        r = raws[e_shstrndx]
        shstr = data[r[4]:r[4] + r[5]]

    sections = []
    for r in raws:
        name_off, sh_type = r[0], r[1]
        addr, offset, size = r[3], r[4], r[5]
        link, entsize = r[6], r[9]
        name = ""
        if 0 <= name_off < len(shstr):
            end = shstr.find(b"\x00", name_off)
            name = shstr[name_off:end if end >= 0 else len(shstr)].decode(
                "utf-8", "replace")
        sections.append({
            "name": name, "address": addr, "size": size, "offset": offset,
            "_type": sh_type, "_link": link, "_entsize": entsize,
            "_flags": r[2],
        })
    return sections


def _elf_program_headers(data, bits, e):
    """PT_LOAD / PT_DYNAMIC / PT_INTERP segments."""
    if bits == 64:
        if len(data) < 64:
            return []
        (e_phoff,) = struct.unpack_from(e + "Q", data, 0x20)
        e_phentsize, e_phnum = struct.unpack_from(e + "HH", data, 0x36)
        fmt, size = e + "IIQQQQQQ", 56
    else:
        if len(data) < 52:
            return []
        (e_phoff,) = struct.unpack_from(e + "I", data, 0x1C)
        e_phentsize, e_phnum = struct.unpack_from(e + "HH", data, 0x2A)
        fmt, size = e + "IIIIIIII", 32
    if e_phoff == 0 or e_phentsize < size:
        return []
    # Extended numbering via section header 0 is rare for phnum; cap it.
    e_phnum = min(e_phnum, 1024)
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + size > len(data):
            break
        r = struct.unpack_from(fmt, data, off)
        if bits == 64:
            p_type, p_flags, p_offset, p_vaddr = r[0], r[1], r[2], r[3]
            p_filesz, p_memsz = r[5], r[6]
        else:
            p_type, p_offset, p_vaddr = r[0], r[1], r[2]
            p_filesz, p_memsz, p_flags = r[4], r[5], r[6]
        segs.append({"type": p_type, "flags": p_flags, "offset": p_offset,
                     "vaddr": p_vaddr, "filesz": p_filesz,
                     "memsz": p_memsz})
    return segs


def _elf_dynamic(data, segs, bits, e):
    """DT_* entries from PT_DYNAMIC: {tag: [values]}."""
    dyn = {}
    seg = next((s for s in segs if s["type"] == 2), None)  # PT_DYNAMIC
    if seg is None:
        return dyn
    entsize = 16 if bits == 64 else 8
    count = min(seg["filesz"] // entsize, 4096)
    for i in range(count):
        off = seg["offset"] + i * entsize
        if off + entsize > len(data):
            break
        if bits == 64:
            tag, val = struct.unpack_from(e + "qQ", data, off)
        else:
            tag, val = struct.unpack_from(e + "iI", data, off)
        if tag == 0:  # DT_NULL
            break
        dyn.setdefault(tag, []).append(val)
    return dyn


def _elf_vaddr_to_off(segs, vaddr):
    for s in segs:
        if s["type"] == 1 and s["vaddr"] <= vaddr < s["vaddr"] + s["filesz"]:
            return s["offset"] + (vaddr - s["vaddr"])
    return None


def _elf_parse_symbols(data, symtab_off, count, strtab, bits, e):
    entsize = 24 if bits == 64 else 16
    out = []
    for i in range(min(count, _MAX_SYMBOLS)):
        off = symtab_off + i * entsize
        try:
            if bits == 64:
                name_off, info, _other, shndx, value, size = \
                    struct.unpack_from(e + "IBBHQQ", data, off)
            else:
                name_off, value, size, info, _other, shndx = \
                    struct.unpack_from(e + "IIIBBH", data, off)
        except struct.error:
            break
        name = ""
        if 0 <= name_off < len(strtab):
            end = strtab.find(b"\x00", name_off)
            name = strtab[name_off:end if end >= 0 else len(strtab)] \
                .decode("utf-8", "replace")
        stype = info & 0xF
        kind = ("function" if stype in (_ELF_STT_FUNC, _ELF_STT_GNU_IFUNC)
                else "object" if stype == _ELF_STT_OBJECT else "other")
        out.append({"name": name, "address": value, "size": size,
                    "kind": kind, "_shndx": shndx, "_bind": info >> 4})
    return out


def _elf_symbols(data, sections, bits, e):
    symbols, per_section = [], {}
    for idx, sec in enumerate(sections):
        if sec["_type"] not in (_ELF_SHT_SYMTAB, _ELF_SHT_DYNSYM):
            continue
        link = sec["_link"]
        if not (0 <= link < len(sections)):
            continue
        strsec = sections[link]
        strtab = data[strsec["offset"]:strsec["offset"] + strsec["size"]]
        entsize = sec["_entsize"] or (24 if bits == 64 else 16)
        lst = _elf_parse_symbols(data, sec["offset"],
                                 sec["size"] // entsize, strtab, bits, e)
        per_section[idx] = lst
        symbols.extend(s for s in lst if s["name"])
        if len(symbols) >= _MAX_SYMBOLS:
            break
    return symbols, per_section


def _elf_dynamic_symbols(data, segs, dyn, bits, e):
    """Symbols from PT_DYNAMIC when section headers are gone.

    Count comes from DT_HASH (nchain) or the GNU hash table walk;
    without either, the symbol table size is bounded by the string
    table address (the usual layout) and capped.
    """
    symtab_va = (dyn.get(6) or [None])[0]      # DT_SYMTAB
    strtab_va = (dyn.get(5) or [None])[0]      # DT_STRTAB
    strsz = (dyn.get(10) or [0])[0]            # DT_STRSZ
    syment = (dyn.get(11) or [24 if bits == 64 else 16])[0]
    if symtab_va is None or strtab_va is None:
        return [], b""
    sym_off = _elf_vaddr_to_off(segs, symtab_va)
    str_off = _elf_vaddr_to_off(segs, strtab_va)
    if sym_off is None or str_off is None:
        return [], b""
    strtab = data[str_off:str_off + strsz] if strsz else data[str_off:]
    count = None
    hash_va = (dyn.get(4) or [None])[0]        # DT_HASH
    if hash_va is not None:
        hoff = _elf_vaddr_to_off(segs, hash_va)
        if hoff is not None and hoff + 8 <= len(data):
            count = _u(data, hoff + 4, 4, e)   # nchain
    if count is None:
        gnu_va = (dyn.get(0x6FFFFEF5) or [None])[0]  # DT_GNU_HASH
        if gnu_va is not None:
            goff = _elf_vaddr_to_off(segs, gnu_va)
            if goff is not None and goff + 16 <= len(data):
                nbuckets, symoffset, bloom_size = struct.unpack_from(
                    e + "III", data, goff)
                bloom_entry = 8 if bits == 64 else 4
                buckets_off = goff + 16 + bloom_size * bloom_entry
                max_sym = 0
                for i in range(min(nbuckets, 1 << 20)):
                    boff = buckets_off + i * 4
                    if boff + 4 > len(data):
                        break
                    max_sym = max(max_sym, _u(data, boff, 4, e))
                if max_sym >= symoffset:
                    chain_off = buckets_off + nbuckets * 4
                    idx = max_sym
                    guard = 0
                    while guard < _MAX_SYMBOLS:
                        guard += 1
                        coff = chain_off + (idx - symoffset) * 4
                        if coff + 4 > len(data):
                            break
                        if _u(data, coff, 4, e) & 1:
                            break
                        idx += 1
                    count = idx + 1
    if count is None:
        if strtab_va > symtab_va:
            count = (strtab_va - symtab_va) // syment
        else:
            count = 0
    symbols = _elf_parse_symbols(data, sym_off, count, strtab, bits, e)
    return symbols, strtab


def _elf_relocations(data, sections, per_section, bits, e, machine,
                     segs=None, dyn=None, dyn_symbols=None):
    """All relocations: [{address, type, type_name, symbol}]."""
    names = _ELF_RELOC_NAMES.get(machine, {})
    out = []

    def add(r_offset, r_type, sym_name):
        if len(out) < _MAX_RELOCS:
            out.append({"address": r_offset, "type": r_type,
                        "type_name": names.get(r_type, "type%d" % r_type),
                        "symbol": sym_name or None})

    def parse(off, count, is_rela, syms):
        entsize = (24 if is_rela else 16) if bits == 64 else \
            (12 if is_rela else 8)
        for i in range(min(count, _MAX_RELOCS)):
            roff = off + i * entsize
            try:
                if bits == 64:
                    r_offset, r_info = struct.unpack_from(
                        e + "QQ", data, roff)
                    r_sym, r_type = r_info >> 32, r_info & 0xFFFFFFFF
                else:
                    r_offset, r_info = struct.unpack_from(
                        e + "II", data, roff)
                    r_sym, r_type = r_info >> 8, r_info & 0xFF
            except struct.error:
                break
            sym_name = syms[r_sym]["name"] \
                if 0 <= r_sym < len(syms) else ""
            add(r_offset, r_type, sym_name)

    saw_section_relocs = False
    for idx, sec in enumerate(sections):
        if sec["_type"] not in (_ELF_SHT_RELA, _ELF_SHT_REL):
            continue
        saw_section_relocs = True
        syms = per_section.get(sec["_link"], [])
        entsize = sec["_entsize"] or ((24 if sec["_type"] == _ELF_SHT_RELA
                                       else 16) if bits == 64 else
                                      (12 if sec["_type"] == _ELF_SHT_RELA
                                       else 8))
        parse(sec["offset"], sec["size"] // entsize,
              sec["_type"] == _ELF_SHT_RELA, syms)
    if not saw_section_relocs and dyn:
        syms = dyn_symbols or []
        for tag, size_tag, is_rela in ((7, 8, True), (17, 18, False),
                                       (23, 2, None)):
            va = (dyn.get(tag) or [None])[0]
            if va is None:
                continue
            off = _elf_vaddr_to_off(segs or [], va)
            if off is None:
                continue
            if tag == 23:  # DT_JMPREL: kind from DT_PLTREL
                pltrel = (dyn.get(20) or [7])[0]
                is_rela = pltrel == 7
                total = (dyn.get(2) or [0])[0]  # DT_PLTRELSZ
            else:
                total = (dyn.get(size_tag) or [0])[0]
            entsize = (24 if is_rela else 16) if bits == 64 else \
                (12 if is_rela else 8)
            parse(off, total // entsize if entsize else 0, is_rela, syms)
    return out


def _elf_plt(data, sections, relocations, machine, segs):
    """Map PLT stub address -> imported name, and GOT slot -> name.

    Exact where the stub encoding allows it: x86/x86-64 ``jmp *got``,
    AArch64 ``adrp x16`` + ``ldr x17,[x16,#off]``, ARM32
    ``add ip,pc``/``add ip,ip``/``ldr pc,[ip,#off]!``.  Sequential
    fallback (stub order = relocation order) only when no stub
    decoded, with the machine's real stub size.
    """
    jump_type = _ELF_JUMP_SLOT.get(machine)
    got_to_name = {}
    ordered = []
    for r in relocations:
        if jump_type is not None and r["type"] != jump_type:
            continue
        if r["symbol"]:
            got_to_name[r["address"]] = r["symbol"]
            ordered.append(r["symbol"])
    iat = dict(got_to_name)
    if not ordered:
        return {}, iat
    plt_secs = [s for s in sections
                if s["name"] in (".plt", ".plt.sec", ".plt.got")
                and s["size"] > 0]
    if not plt_secs and segs:
        # No section headers: the PLT lives in the executable PT_LOAD;
        # stub scanning there is still exact for x86/AArch64 forms.
        for s in segs:
            if s["type"] == 1 and s["flags"] & 1 and s["filesz"]:
                plt_secs.append({"name": ".plt", "address": s["vaddr"],
                                 "size": s["filesz"],
                                 "offset": s["offset"]})
    plt = {}
    for sec in plt_secs:
        blob = data[sec["offset"]:sec["offset"] + sec["size"]]
        base = sec["address"]
        if machine in (62, 3):
            for m in re.finditer(rb"\xff\x25(....)", blob, re.DOTALL):
                disp = struct.unpack("<i", m.group(1))[0]
                stub = base + m.start()
                entry = stub
                if m.start() >= 4 and blob[m.start() - 4:m.start()] == \
                        b"\xf3\x0f\x1e\xfa":
                    entry = stub - 4
                if machine == 62:
                    got = stub + 6 + disp
                else:  # x86: jmp *disp32 (absolute)
                    got = disp & 0xFFFFFFFF
                name = got_to_name.get(got)
                if name:
                    plt[entry] = name
        elif machine == 183:  # AArch64 adrp x16 + ldr x17, [x16, #off]
            for off in range(0, len(blob) - 8, 4):
                w1, w2 = struct.unpack_from("<II", blob, off)
                if w1 & 0x9F00001F != 0x90000010:  # adrp x16, page
                    continue
                imm = ((w1 >> 3) & 0x1FFFFC) | ((w1 >> 29) & 3)
                if imm >> 20:
                    imm -= 1 << 21
                page = ((base + off) & ~0xFFF) + (imm << 12)
                if w2 & 0xFFC003FF == 0xF9400211:  # ldr x17,[x16,#imm12*8]
                    got = page + (((w2 >> 10) & 0xFFF) << 3)
                elif w2 & 0xFFC003FF == 0xF8400211:  # ldur x17,[x16,#s9]
                    disp = (w2 >> 12) & 0x1FF
                    if disp >> 8:
                        disp -= 1 << 9
                    got = page + disp
                else:
                    continue
                name = got_to_name.get(got)
                if name:
                    plt[base + off] = name
        elif machine == 40:  # ARM32 PLT stub
            for off in range(0, len(blob) - 12, 4):
                w1, w2, w3 = struct.unpack_from("<III", blob, off)
                # add ip, pc, #imm12 (rotated) ; add ip, ip, #imm12 ;
                # ldr pc, [ip, #imm12]!
                if w1 & 0xFFFFF000 != 0xE28FC000 or \
                        w2 & 0xFFFFF000 != 0xE28CC000 or \
                        w3 & 0xFFFFF000 != 0xE5BCF000:
                    continue

                def imm12(w):
                    rot = ((w >> 8) & 0xF) * 2
                    v = w & 0xFF
                    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF \
                        if rot else v
                got = (base + off + 8 + imm12(w1) + imm12(w2)
                       + (w3 & 0xFFF)) & 0xFFFFFFFF
                name = got_to_name.get(got)
                if name:
                    plt[base + off] = name
    if plt:
        return plt, iat
    # Sequential fallback with real stub sizes.  PLT0 occupies the
    # first stub slot (two on AArch64: resolver + lazy-binding stub).
    stub_size = {62: 16, 3: 16, 183: 16, 40: 12}.get(machine, 16)
    plt0_slots = 2 if machine == 183 else 1
    for sec in plt_secs:
        if sec["name"] not in (".plt", ".plt.sec"):
            continue
        skip = stub_size * plt0_slots if sec["name"] == ".plt" else 0
        for i, name in enumerate(ordered):
            addr = sec["address"] + skip + i * stub_size
            if addr < sec["address"] + sec["size"]:
                plt.setdefault(addr, name)
        if plt:
            break
    return plt, iat
def _uleb(data: bytes, off: int) -> tuple[int, int]:
    result = shift = 0
    while off < len(data) and shift < 70:
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            break
        shift += 7
    return result, off


def _sleb(data: bytes, off: int) -> tuple[int, int]:
    result = shift = 0
    while off < len(data) and shift < 70:
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                result -= 1 << shift
            break
    return result, off


def _eh_value(data: bytes, off: int, enc: int, e: str, bits: int,
              pcrel_base: int) -> tuple[int, int] | None:
    """Decode one DWARF exception-header encoded pointer."""
    if enc == 0xFF:  # DW_EH_PE_omit
        return None
    fmt = enc & 0x0F
    app = enc & 0x70
    if enc & 0x80:  # indirect: not resolvable statically here
        return None
    try:
        if fmt == 0x00:  # absptr
            size = 8 if bits == 64 else 4
            val = int.from_bytes(data[off:off + size],
                                 "little" if e == "<" else "big")
            off += size
        elif fmt == 0x01:
            val, off = _uleb(data, off)
        elif fmt == 0x02:
            val = _u(data, off, 2, e); off += 2
        elif fmt == 0x03:
            val = _u(data, off, 4, e); off += 4
        elif fmt == 0x04:
            val = _u(data, off, 8, e); off += 8
        elif fmt == 0x09:
            val, off = _sleb(data, off)
        elif fmt == 0x0A:
            val = _s(data, off, 2, e); off += 2
        elif fmt == 0x0B:
            val = _s(data, off, 4, e); off += 4
        elif fmt == 0x0C:
            val = _s(data, off, 8, e); off += 8
        else:
            return None
    except (struct.error, IndexError):
        return None
    if app == 0x10:  # pcrel: relative to the field's own address
        val += pcrel_base
    elif app != 0x00:  # textrel/datarel/funcrel/aligned: unsupported
        return None
    return val, off


def _s(data: bytes, off: int, size: int, e: str) -> int:
    return int.from_bytes(data[off:off + size],
                          "little" if e == "<" else "big", signed=True)


def _elf_eh_frame_functions(data: bytes, sections: list[dict], bits: int,
                            e: str) -> list[dict]:
    sec = next((s for s in sections if s["name"] == ".eh_frame"), None)
    if sec is None or sec["size"] == 0:
        return []
    blob = data[sec["offset"]:sec["offset"] + sec["size"]]
    base = sec["address"]
    cies: dict[int, int] = {}  # CIE offset -> FDE encoding
    funcs: list[dict] = []
    off = 0
    guard = 0
    while off + 8 <= len(blob) and guard < _MAX_FUNCTIONS * 2:
        guard += 1
        length = _u(blob, off, 4, e)
        if length == 0:  # terminator
            break
        if length == 0xFFFFFFFF:  # 64-bit DWARF: rare, stop honestly
            break
        entry_end = off + 4 + length
        if entry_end > len(blob) or length < 4:
            break
        cie_ptr = _u(blob, off + 4, 4, e)
        body = off + 8
        if cie_ptr == 0:  # CIE
            try:
                version = blob[body]
                aug_end = blob.find(b"\x00", body + 1)
                if aug_end < 0:
                    off = entry_end
                    continue
                aug = blob[body + 1:aug_end]
                p = aug_end + 1
                if version == 3:
                    p += 2  # address size + segment selector size
                _code_align, p = _uleb(blob, p)
                _data_align, p = _sleb(blob, p)
                if version == 1:
                    p += 1
                else:
                    _ra, p = _uleb(blob, p)
                fde_enc = 0x00
                if aug[:1] == b"z":
                    _aug_len, p = _uleb(blob, p)
                    for ch in aug[1:]:
                        c = chr(ch)
                        if c == "R":
                            fde_enc = blob[p]; p += 1
                        elif c == "P":
                            enc = blob[p]; p += 1
                            got = _eh_value(blob, p, enc, e, bits,
                                            base + p)
                            if got is None:
                                p = entry_end
                                break
                            p = got[1]
                        elif c == "L":
                            p += 1
                        elif c == "B":
                            p += 1
                        elif c == "G":
                            p += 1
                        elif c == "S":
                            pass
                        else:
                            break
                cies[off] = fde_enc
            except (IndexError, struct.error):
                pass
        else:
            cie_off = off + 4 - cie_ptr
            enc = cies.get(cie_off)
            if enc is not None:
                got = _eh_value(blob, body, enc, e, bits, base + body)
                if got is not None:
                    start, p = got
                    # address_range uses the format half of the encoding
                    # as a plain (non-pcrel) value.
                    got2 = _eh_value(blob, p, enc & 0x0F, e, bits, 0)
                    size = got2[0] if got2 else 0
                    if start > 0 and 0 < size <= 0x1000000:
                        funcs.append({
                            "name": "sub_%x" % start, "address": start,
                            "size": size, "source": "eh_frame"})
        off = entry_end
    return funcs


def _elf_arm_exidx_functions(data, sections, e):
    """Function starts from .ARM.exidx (prel31 entries, 8 bytes each).

    ARM32 unwind metadata: each entry is (prel31 function offset,
    unwind descriptor).  This is the stripped-ARM32 equivalent of
    .eh_frame FDEs.
    """
    sec = next((s for s in sections
                if s["name"] == ".ARM.exidx"
                or s.get("_type") == _ELF_SHT_ARM_EXIDX), None)
    if sec is None or sec["size"] < 8:
        return []
    funcs = []
    for i in range(min(sec["size"] // 8, _MAX_FUNCTIONS)):
        off = sec["offset"] + i * 8
        if off + 8 > len(data):
            break
        word = _u(data, off, 4, e)
        disp = word & 0x7FFFFFFF
        if disp >> 30:
            disp -= 1 << 31
        addr = (sec["address"] + i * 8 + disp) & 0xFFFFFFFF
        code = [s for s in sections if s["name"] == ".text"]
        if addr and (not code or any(
                s["address"] <= (addr & ~1) < s["address"] + s["size"]
                for s in code)):
            funcs.append({"name": "sub_%x" % addr, "address": addr,
                          "size": 0, "source": "arm_exidx"})
    return funcs


def _analyze_elf(data: bytes, fmt: dict) -> dict:
    result = _empty()
    bits = fmt.get("bits") or (64 if data[4] == 2 else 32)
    e = "<" if fmt.get("endian") != "big" else ">"
    result["bits"] = bits
    result["arch"] = fmt.get("arch", "unknown")
    result["arch_canonical"] = _CANONICAL.get(result["arch"],
                                              result["arch"])
    if bits == 64 and len(data) >= 0x30:
        result["entry"] = struct.unpack_from(e + "Q", data, 0x18)[0]
    elif len(data) >= 0x1C:
        result["entry"] = struct.unpack_from(e + "I", data, 0x18)[0]
    machine = _u(data, 18, 2, e) if len(data) >= 20 else 0

    sections = _elf_sections(data, bits, e)
    segs = _elf_program_headers(data, bits, e)
    dyn = _elf_dynamic(data, segs, bits, e)

    interp = next((s for s in segs if s["type"] == 3), None)  # PT_INTERP
    if interp is not None:
        result["interpreter"] = _cstr(data, interp["offset"], 256) or None
    loads = [s for s in segs if s["type"] == 1]
    if loads:
        result["image_base"] = min(s["vaddr"] for s in loads)

    if sections:
        result["sections"] = [
            {"name": s["name"], "address": s["address"],
             "size": s["size"], "offset": s["offset"]} for s in sections]
    else:
        # No section headers: synthesize loadable "sections" from
        # PT_LOAD so string extraction and address mapping still work.
        result["sections"] = [
            {"name": "PT_LOAD%d" % i, "address": s["vaddr"],
             "size": s["filesz"], "offset": s["offset"]}
            for i, s in enumerate(loads)]

    symbols, per_section = _elf_symbols(data, sections, bits, e)
    dyn_symbols, dyn_strtab = _elf_dynamic_symbols(data, segs, dyn,
                                                   bits, e)
    if not symbols and dyn_symbols:
        symbols = [s for s in dyn_symbols if s["name"]]
    elif dyn_symbols:
        have = {(s["name"], s["address"]) for s in symbols}
        for s in dyn_symbols:
            if s["name"] and (s["name"], s["address"]) not in have:
                symbols.append(s)

    # DT_NEEDED library names.
    strtab_va = (dyn.get(5) or [None])[0]
    if strtab_va is not None:
        str_off = _elf_vaddr_to_off(segs, strtab_va)
        strsz = (dyn.get(10) or [0])[0]
        if str_off is not None:
            strtab = data[str_off:str_off + strsz] if strsz \
                else data[str_off:]
            for needed_off in dyn.get(1, []):  # DT_NEEDED
                if 0 <= needed_off < len(strtab):
                    end = strtab.find(b"\x00", needed_off)
                    name = strtab[needed_off:
                                  end if end >= 0 else len(strtab)] \
                        .decode("utf-8", "replace")
                    if name and name not in result["needed_libraries"]:
                        result["needed_libraries"].append(name)

    result["symbols"] = [
        {"name": s["name"], "address": s["address"], "size": s["size"],
         "kind": s["kind"]} for s in symbols]

    imports, exports, funcs = [], [], []
    for s in symbols:
        if s["_shndx"] == _ELF_SHN_UNDEF:
            if s["name"] not in imports:
                imports.append(s["name"])
        else:
            if s["_bind"] in (1, 2) and s["name"] not in exports:
                exports.append(s["name"])
            if s["kind"] == "function" and s["address"] > 0:
                funcs.append({"name": s["name"], "address": s["address"],
                              "size": s["size"], "source": "symbol"})
    result["imports"] = imports
    result["exports"] = exports

    result["relocations"] = _elf_relocations(
        data, sections, per_section, bits, e, machine,
        segs=segs, dyn=dyn, dyn_symbols=dyn_symbols)
    plt, iat = _elf_plt(data, sections, result["relocations"], machine,
                        segs)
    result["plt"] = plt
    result["iat"] = iat
    for addr, name in plt.items():
        funcs.append({"name": name, "address": addr, "size": 16,
                      "source": "plt"})
    plt_ranges = [(s["address"], s["address"] + s["size"])
                  for s in sections
                  if s["name"] in (".plt", ".plt.sec", ".plt.got")]
    funcs.extend(
        f for f in _elf_eh_frame_functions(data, sections, bits, e)
        if not any(lo <= f["address"] < hi for lo, hi in plt_ranges))
    funcs.extend(_elf_arm_exidx_functions(data, sections, e))
    result["functions"] = _merge_functions(funcs)
    result["strings"] = _extract_strings(data, result["sections"])

    candidates = _blob_candidates_from_symbols(result["symbols"],
                                               result["sections"])
    candidates += _blob_candidates_from_sections(
        data, result["sections"], (".rodata", ".data.rel.ro"),
        "elf-section-scan")
    if not sections:
        # Headerless: scan read-only load segments for the marker.
        for i, s in enumerate(loads):
            fake = {"name": "PT_LOAD%d" % i, "address": s["vaddr"],
                    "size": s["filesz"], "offset": s["offset"]}
            candidates += _blob_candidates_from_sections(
                data, [fake], (fake["name"],), "elf-segment-scan")
    result["constants_blob_candidates"] = _dedupe_candidates(candidates)
    result["constants_blob"] = result["constants_blob_candidates"][0] \
        if result["constants_blob_candidates"] else None
    return result


# ----------------------------------------------------------------- PE

def _analyze_pe(data: bytes, fmt: dict) -> dict:
    from .pe import analyze_pe as _pe_analyze

    result = _empty()
    pe = _pe_analyze(data)
    if pe is None:
        result["strings"] = _extract_strings(data, [])
        return result
    result.update({
        "arch": pe["arch"], "bits": pe["bits"],
        "arch_canonical": _CANONICAL.get(pe["arch"], pe["arch"]),
        "entry": pe["entry"], "image_base": pe["image_base"],
        "sections": pe["sections"], "imports": pe["imports"],
        "import_dlls": pe["import_dlls"], "iat": pe["iat"],
        "exports": pe["exports"],
        "export_forwarders": pe["export_forwarders"],
        "symbols": pe["symbols"], "relocations": [
            {"address": r["address"], "type": r["type"],
             "type_name": r["type_name"], "symbol": None}
            for r in pe["relocations"]],
        "resources": pe["resources"], "overlay": pe["overlay"],
        "constants_blob": pe["constants_blob"],
        "constants_blob_candidates": pe["constants_blob_candidates"],
    })
    # PE has no PLT; the IAT slot map is the call-resolution table.
    result["plt"] = dict(pe["iat"])
    result["functions"] = _merge_functions(pe["functions"])
    result["strings"] = _extract_strings(data, result["sections"])
    return result


# -------------------------------------------------------------- Mach-O

_MACHO_CODE_SECTIONS = ("__text", "__stubs", "__stub_helper")


def _macho_export_trie(data, base_off, trie_off, trie_size, e):
    """Parse the dyld export trie: {name: address_offset}.

    Iterative with a visited set: a cyclic trie in a hostile file
    terminates instead of looping.
    """
    out = {}
    if not trie_off or not trie_size:
        return out
    start = base_off + trie_off
    end = min(start + trie_size, len(data))
    if start >= end:
        return out
    stack = [(start, "")]
    visited = set()
    guard = 0
    while stack and guard < _MAX_SYMBOLS:
        guard += 1
        off, prefix = stack.pop()
        if off in visited or off >= end:
            continue
        visited.add(off)
        term_size, p = _uleb(data, off)
        if term_size:
            flags, p2 = _uleb(data, p)
            addr, _p3 = _uleb(data, p2)
            if not flags & 0x08:  # not EXPORT_SYMBOL_FLAGS_REEXPORT
                out[prefix] = addr
            p += term_size
        if p >= end:
            continue
        children = data[p]
        p += 1
        for _ in range(children):
            if p >= end:
                break
            label_end = data.find(b"\x00", p, end)
            if label_end < 0:
                break
            label = data[p:label_end].decode("utf-8", "replace")
            child_off, p = _uleb(data, label_end + 1)
            if child_off:
                stack.append((start + child_off, prefix + label))
    return out


def _analyze_macho(data: bytes, fmt: dict) -> dict:
    result = _empty()
    if len(data) < 4:
        return result
    base_off = 0
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        if len(data) < 8:
            return result
        fat64 = magic == b"\xca\xfe\xba\xbf"
        if fat64 and len(data) >= 40:
            base_off = _u(data, 8 + 8, 8, ">")
        elif len(data) >= 28:
            base_off = _u(data, 8 + 8, 4, ">")
        if base_off >= len(data):
            return result
        magic = data[base_off:base_off + 4]
    thin = {b"\xfe\xed\xfa\xce": (">", 32), b"\xce\xfa\xed\xfe": ("<", 32),
            b"\xfe\xed\xfa\xcf": (">", 64), b"\xcf\xfa\xed\xfe": ("<", 64)}
    if magic not in thin:
        return result
    e, bits = thin[magic]
    result["bits"] = bits
    result["arch"] = fmt.get("arch", "unknown")
    result["arch_canonical"] = _CANONICAL.get(result["arch"],
                                              result["arch"])
    hdr_size = 32 if bits == 64 else 28
    if base_off + hdr_size > len(data):
        return result
    ncmds = _u(data, base_off + 16, 4, e)

    sections = []          # public shape + internals
    segments = []          # (name, vmaddr, fileoff, filesize)
    symtab = dysymtab = func_starts = None
    export_trie = None
    indirect_symoff = indirect_count = 0
    off = base_off + hdr_size
    for _ in range(min(ncmds, 4096)):
        if off + 8 > len(data):
            break
        cmd = _u(data, off, 4, e)
        cmdsize = _u(data, off + 4, 4, e)
        if cmdsize < 8:
            break
        cmd &= ~0x80000000  # LC_REQ_DYLD
        if cmd == 0x19 and bits == 64 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = data[off + 8:off + 24].split(b"\x00")[0].decode(
                "utf-8", "replace")
            vmaddr = _u(data, off + 24, 8, e)
            fileoff = _u(data, off + 40, 8, e)
            filesize = _u(data, off + 48, 8, e)
            segments.append((segname, vmaddr, fileoff, filesize))
            nsects = _u(data, off + 64, 4, e)
            for i in range(min(nsects, _MAX_SECTIONS)):
                soff = off + 72 + i * 80
                if soff + 80 > len(data):
                    break
                name = data[soff:soff + 16].split(b"\x00")[0].decode(
                    "utf-8", "replace")
                seg = data[soff + 16:soff + 32].split(b"\x00")[0].decode(
                    "utf-8", "replace")
                sections.append({
                    "name": "%s,%s" % (seg, name),
                    "address": _u(data, soff + 32, 8, e),
                    "size": _u(data, soff + 40, 8, e),
                    "offset": base_off + _u(data, soff + 48, 4, e),
                    "_flags": _u(data, soff + 64, 4, e),
                    "_reserved1": _u(data, soff + 68, 4, e),
                    "_reserved2": _u(data, soff + 72, 4, e),
                    "_reloff": _u(data, soff + 56, 4, e),
                    "_nreloc": _u(data, soff + 60, 4, e),
                })
        elif cmd == 0x1 and cmdsize >= 56:  # LC_SEGMENT (32-bit)
            segname = data[off + 8:off + 24].split(b"\x00")[0].decode(
                "utf-8", "replace")
            segments.append((segname, _u(data, off + 24, 4, e),
                             _u(data, off + 32, 4, e),
                             _u(data, off + 36, 4, e)))
            nsects = _u(data, off + 48, 4, e)
            for i in range(min(nsects, _MAX_SECTIONS)):
                soff = off + 56 + i * 68
                if soff + 68 > len(data):
                    break
                name = data[soff:soff + 16].split(b"\x00")[0].decode(
                    "utf-8", "replace")
                seg = data[soff + 16:soff + 32].split(b"\x00")[0].decode(
                    "utf-8", "replace")
                sections.append({
                    "name": "%s,%s" % (seg, name),
                    "address": _u(data, soff + 32, 4, e),
                    "size": _u(data, soff + 36, 4, e),
                    "offset": base_off + _u(data, soff + 40, 4, e),
                    "_flags": _u(data, soff + 52, 4, e),
                    "_reserved1": _u(data, soff + 56, 4, e),
                    "_reserved2": _u(data, soff + 60, 4, e),
                    "_reloff": _u(data, soff + 44, 4, e),
                    "_nreloc": _u(data, soff + 48, 4, e),
                })
        elif cmd == 0x2 and cmdsize >= 24:  # LC_SYMTAB
            symtab = (_u(data, off + 8, 4, e), _u(data, off + 12, 4, e),
                      _u(data, off + 16, 4, e), _u(data, off + 20, 4, e))
        elif cmd == 0xB and cmdsize >= 80:  # LC_DYSYMTAB
            dysymtab = (_u(data, off + 56, 4, e), _u(data, off + 60, 4, e))
            indirect_symoff = _u(data, off + 56, 4, e)
            indirect_count = _u(data, off + 60, 4, e)
        elif cmd == 0x26 and cmdsize >= 16:  # LC_FUNCTION_STARTS
            func_starts = (_u(data, off + 8, 4, e),
                           _u(data, off + 12, 4, e))
        elif cmd in (0x33, 0x80000022) and cmdsize >= 16:
            # LC_DYLD_EXPORTS_TRIE (0x33 | LC_REQ_DYLD) /
            # LC_DYLD_INFO_ONLY export_off/export_size at +40/+44.
            if cmd == 0x33:
                export_trie = (_u(data, off + 8, 4, e),
                               _u(data, off + 12, 4, e))
            elif cmdsize >= 48:
                export_trie = (_u(data, off + 40, 4, e),
                               _u(data, off + 44, 4, e))
        elif cmd == 0x28 and cmdsize >= 24:  # LC_MAIN
            result["entry"] = _u(data, off + 8, 8, e)
        elif cmd in (0xC, 0xD, 0xE, 0x80000018, 0x8000001F, 0x80000020) \
                and cmdsize >= 24:
            # LC_LOAD_DYLIB and friends: name offset at +8.
            name_off = _u(data, off + 8, 4, e)
            if 0 < name_off < cmdsize:
                lib = _cstr(data, off + name_off, 512)
                if lib and lib not in result["needed_libraries"]:
                    result["needed_libraries"].append(lib)
        off += cmdsize

    result["sections"] = [
        {"name": s["name"], "address": s["address"], "size": s["size"],
         "offset": s["offset"]} for s in sections]
    text_seg = next((s for s in segments if s[0] == "__TEXT"), None)
    text = next((s for s in sections if s["name"].endswith("__text")),
                None)
    if text_seg:
        result["image_base"] = text_seg[1]
    elif text:
        result["image_base"] = text["address"] - text["offset"] + base_off

    def section_of(addr):
        for s in sections:
            if s["size"] and s["address"] <= addr < s["address"] + s["size"]:
                return s
        return None

    symbols, imports, exports, funcs = [], [], [], []
    raw_symbols = []  # index-aligned, for the indirect symbol table
    if symtab:
        sym_off, nsyms, str_off, str_size = symtab
        strtab = data[base_off + str_off:base_off + str_off + str_size]
        entsize = 16 if bits == 64 else 12
        for i in range(min(nsyms, _MAX_SYMBOLS)):
            soff = base_off + sym_off + i * entsize
            if soff + entsize > len(data):
                break
            name_off = _u(data, soff, 4, e)
            n_type = data[soff + 4]
            n_sect = data[soff + 5]
            value = _u(data, soff + 8, 8 if bits == 64 else 4, e)
            name = ""
            if 0 <= name_off < len(strtab):
                end = strtab.find(b"\x00", name_off)
                name = strtab[name_off:end if end >= 0 else len(strtab)] \
                    .decode("utf-8", "replace")
            clean = name[1:] if name.startswith("_") else name
            raw_symbols.append(clean)
            if not name or n_type & 0xE0:  # stab debug entries
                continue
            n_ext = bool(n_type & 0x01)
            n_sect_type = n_type & 0x0E
            if n_sect_type == 0x0:  # N_UNDF: import
                if clean not in imports:
                    imports.append(clean)
                symbols.append({"name": clean, "address": 0, "size": 0,
                                "kind": "import"})
            else:
                # A defined symbol is a function only when it lives in
                # a code section; constant_bin_data in __const is data.
                sec = sections[n_sect - 1] \
                    if 1 <= n_sect <= len(sections) else section_of(value)
                is_code = bool(sec) and (
                    sec["name"].rsplit(",", 1)[-1] in _MACHO_CODE_SECTIONS
                    or sec.get("_flags", 0) & 0x80000400)  # S_ATTR_PURE/...
                symbols.append({"name": clean, "address": value,
                                "size": 0,
                                "kind": "function" if is_code else "object"})
                if n_ext and clean not in exports:
                    exports.append(clean)
                if value and is_code:
                    funcs.append({"name": clean, "address": value,
                                  "size": 0, "source": "symbol"})

    # Export trie: authoritative for stripped dylibs (no symtab).
    if export_trie:
        trie = _macho_export_trie(data, base_off, export_trie[0],
                                  export_trie[1], e)
        for name, addr_off in trie.items():
            clean = name[1:] if name.startswith("_") else name
            addr = result["image_base"] + addr_off
            if clean not in exports:
                exports.append(clean)
            sec = section_of(addr)
            is_code = bool(sec) and sec["name"].rsplit(",", 1)[-1] \
                in _MACHO_CODE_SECTIONS
            if is_code:
                funcs.append({"name": clean, "address": addr, "size": 0,
                              "source": "export-trie"})
            if not any(s["name"] == clean for s in symbols):
                symbols.append({"name": clean, "address": addr, "size": 0,
                                "kind": "function" if is_code
                                else "object"})

    # Stubs + lazy/non-lazy symbol pointers via the indirect table:
    # section reserved1 = first indirect index, reserved2 = stub size.
    plt, iat = {}, {}
    if indirect_symoff and raw_symbols:
        for sec in sections:
            sect_name = sec["name"].rsplit(",", 1)[-1]
            sect_type = sec.get("_flags", 0) & 0xFF
            # S_SYMBOL_STUBS=8, S_LAZY_SYMBOL_POINTERS=7,
            # S_NON_LAZY_SYMBOL_POINTERS=6
            if sect_type not in (6, 7, 8) and sect_name not in (
                    "__stubs", "__la_symbol_ptr", "__got",
                    "__nl_symbol_ptr"):
                continue
            entry_size = sec.get("_reserved2") or (8 if bits == 64 else 4)
            if sect_type == 8 or sect_name == "__stubs":
                entry_size = sec.get("_reserved2") or 12
            if entry_size <= 0:
                continue
            count = sec["size"] // entry_size
            first = sec.get("_reserved1", 0)
            for i in range(min(count, _MAX_FUNCTIONS)):
                idx = first + i
                if idx >= indirect_count:
                    break
                ioff = base_off + indirect_symoff + idx * 4
                if ioff + 4 > len(data):
                    break
                sym_idx = _u(data, ioff, 4, e)
                if sym_idx >= len(raw_symbols):
                    continue
                name = raw_symbols[sym_idx]
                if not name:
                    continue
                addr = sec["address"] + i * entry_size
                if sect_type == 8 or sect_name == "__stubs":
                    plt[addr] = name
                else:
                    iat[addr] = name
    result["plt"] = plt
    result["iat"] = iat
    result["symbols"] = symbols
    result["imports"] = imports
    result["exports"] = exports

    # Section relocations (object files / some dylibs).
    relocs = []
    for sec in sections:
        for i in range(min(sec.get("_nreloc", 0), _MAX_RELOCS)):
            roff = base_off + sec.get("_reloff", 0) + i * 8
            if roff + 8 > len(data):
                break
            r_address = _u(data, roff, 4, e)
            r_info = _u(data, roff + 4, 4, e)
            relocs.append({
                "address": sec["address"] + (r_address & 0x7FFFFFFF),
                "type": (r_info >> 28) & 0xF,
                "type_name": "macho-reloc-%d" % ((r_info >> 28) & 0xF),
                "symbol": None})
            if len(relocs) >= _MAX_RELOCS:
                break
    result["relocations"] = relocs

    if func_starts and text_seg:
        # LC_FUNCTION_STARTS deltas are from the __TEXT segment start,
        # not from __text (they differ whenever headers precede code).
        fs_off, fs_size = func_starts
        blob = data[base_off + fs_off:base_off + fs_off + fs_size]
        addr = text_seg[1]
        p, guard = 0, 0
        while p < len(blob) and guard < _MAX_FUNCTIONS:
            guard += 1
            delta, p = _uleb(blob, p)
            if delta == 0:
                break
            addr += delta
            funcs.append({"name": "sub_%x" % addr, "address": addr,
                          "size": 0, "source": "function_starts"})
    result["functions"] = _merge_functions(funcs)
    result["strings"] = _extract_strings(data, result["sections"])

    candidates = _blob_candidates_from_symbols(symbols,
                                               result["sections"])
    candidates += _blob_candidates_from_sections(
        data, result["sections"],
        ("__TEXT,__const", "__DATA_CONST,__const", "__DATA,__const",
         "__TEXT,__cstring"),
        "macho-section-scan")
    result["constants_blob_candidates"] = _dedupe_candidates(candidates)
    result["constants_blob"] = result["constants_blob_candidates"][0] \
        if result["constants_blob_candidates"] else None
    return result


def analyze_native(path, data: bytes, fmt: dict) -> dict:
    """Analyze native structure.  ``path`` is informational only.

    ``fmt`` is the dict returned by ``detect.detect_format``.  Unknown
    formats still get a bounded string scan; everything else is empty
    rather than guessed.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    data = bytes(data)
    fmt = fmt or {}
    kind = fmt.get("format", "unknown")
    try:
        if kind == "ELF":
            return _analyze_elf(data, fmt)
        if kind == "PE":
            return _analyze_pe(data, fmt)
        if kind == "Mach-O":
            return _analyze_macho(data, fmt)
    except (struct.error, IndexError, OverflowError, ValueError):
        pass
    result = _empty()
    result["arch"] = fmt.get("arch", "unknown")
    result["arch_canonical"] = _CANONICAL.get(result["arch"],
                                              result["arch"])
    result["bits"] = fmt.get("bits", 0)
    result["strings"] = _extract_strings(data, [])
    return result
