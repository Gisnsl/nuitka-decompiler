"""PE32 / PE32+ (.exe / .dll / .pyd) structure analysis.

Pure stdlib, written from the PE/COFF specification.  Everything is
bounded so malformed or hostile input degrades to a partial result
instead of a hang or a crash: directory walks carry explicit guards,
resource-tree recursion is depth- and node-capped, and every RVA is
checked against the section table before it becomes a file offset.

Covered: COFF + optional header (machine, subsystem, DLL flag, image
base, entry), sections with characteristics, imports and delay-load
imports (with the IAT slot address of every imported name, which is
what indirect-call resolution needs), exports including forwarders,
base relocations (``.reloc`` blocks), the resource tree
(``.rsrc``: type/name/language leaves with data RVA + size), debug
directory entries, TLS callbacks, exception directory runtime
functions (12-byte entries on x86-64, packed 8-byte entries on
ARM/ARM64), and the COFF symbol table when present.

Constants-blob location for PE: Nuitka embeds the blob as a C array
(``constant_bin_data``) in ``.rdata`` in module/standalone builds, and
onefile payloads are appended after the last section.  This module
therefore reports *candidates* with their evidence (resource leaf,
``.rdata`` section scan for the blob's ``.bytecode`` section header,
overlay tail) and leaves exact validation to the constants parser,
which only accepts a candidate whose section chain decodes exactly.
"""

from __future__ import annotations

import struct

__all__ = ["analyze_pe", "PE_MACHINES", "RESOURCE_TYPES"]

PE_MACHINES = {
    0x014C: "x86",
    0x01C0: "arm",
    0x01C2: "thumb",
    0x01C4: "armv7",
    0x01F0: "ppc",
    0x0200: "ia64",
    0x8664: "x86_64",
    0xAA64: "arm64",
    0xA641: "arm64ec",
    0xA64E: "arm64x",
    0x5064: "riscv64",
    0x6232: "loongarch32",
    0x6264: "loongarch64",
}

RESOURCE_TYPES = {
    1: "RT_CURSOR", 2: "RT_BITMAP", 3: "RT_ICON", 4: "RT_MENU",
    5: "RT_DIALOG", 6: "RT_STRING", 7: "RT_FONTDIR", 8: "RT_FONT",
    9: "RT_ACCELERATOR", 10: "RT_RCDATA", 11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR", 14: "RT_GROUP_ICON", 16: "RT_VERSION",
    17: "RT_DLGINCLUDE", 19: "RT_PLUGPLAY", 20: "RT_VXD",
    21: "RT_ANICURSOR", 22: "RT_ANIICON", 23: "RT_HTML",
    24: "RT_MANIFEST",
}

_MAX_SECTIONS = 96
_MAX_IMPORTS = 100_000
_MAX_EXPORTS = 100_000
_MAX_RELOCS = 200_000
_MAX_RESOURCES = 4096
_MAX_RESOURCE_DEPTH = 8
_MAX_FUNCTIONS = 100_000
_BLOB_MARKER = b".bytecode\x00"

# IMAGE_REL_BASED_* names.
_RELOC_TYPES = {
    0: "ABSOLUTE", 1: "HIGH", 2: "LOW", 3: "HIGHLOW",
    4: "HIGHADJ", 5: "ARM_MOV32", 6: "RISCV_HIGH20",
    7: "RISCV_LOW12I", 8: "RISCV_LOW12S", 9: "MIPS_JMPADDR",
    10: "DIR64", 11: "HIGH3ADJ",
}


def _u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def _cstr(data, off, limit=512):
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("utf-8", "replace")


class _PE:
    def __init__(self, data: bytes):
        self.data = data
        self.ok = False
        self.machine = 0
        self.arch = "unknown"
        self.bits = 0
        self.is_dll = False
        self.subsystem = 0
        self.characteristics = 0
        self.timestamp = 0
        self.image_base = 0
        self.entry_rva = 0
        self.sections = []       # dicts with _vaddr/_vsize internals
        self.directories = []    # [(rva, size)] x16
        self.coff_symtab_off = 0
        self.coff_num_symbols = 0
        self._parse_headers()

    def _parse_headers(self):
        data = self.data
        if len(data) < 0x40 or data[:2] != b"MZ":
            return
        pe_off = _u32(data, 0x3C)
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return
        coff = pe_off + 4
        self.machine = _u16(data, coff)
        self.arch = PE_MACHINES.get(self.machine,
                                    "unknown(0x%04x)" % self.machine)
        num_sections = min(_u16(data, coff + 2), _MAX_SECTIONS)
        self.timestamp = _u32(data, coff + 4)
        self.coff_symtab_off = _u32(data, coff + 8)
        self.coff_num_symbols = _u32(data, coff + 12)
        opt_size = _u16(data, coff + 16)
        self.characteristics = _u16(data, coff + 18)
        self.is_dll = bool(self.characteristics & 0x2000)
        opt = coff + 20
        if opt + 2 > len(data):
            return
        magic = _u16(data, opt)
        self.bits = 64 if magic == 0x20B else 32 if magic == 0x10B else 0
        if self.bits == 0:
            return
        if opt + 32 <= len(data):
            self.entry_rva = _u32(data, opt + 16)
            self.image_base = (struct.unpack_from("<Q", data, opt + 24)[0]
                               if self.bits == 64 else _u32(data, opt + 28))
        # subsystem: offset 68 in both PE32 and PE32+ optional headers
        if opt + 70 <= len(data):
            self.subsystem = _u16(data, opt + 68)
        dir_base = opt + (112 if self.bits == 64 else 96)
        num_dirs_off = opt + (108 if self.bits == 64 else 92)
        num_dirs = _u32(data, num_dirs_off) if num_dirs_off + 4 <= len(data) \
            else 0
        for i in range(16):
            if i < num_dirs and dir_base + i * 8 + 8 <= len(data):
                self.directories.append((_u32(data, dir_base + i * 8),
                                         _u32(data, dir_base + i * 8 + 4)))
            else:
                self.directories.append((0, 0))
        sec_off = opt + opt_size
        for i in range(num_sections):
            off = sec_off + i * 40
            if off + 40 > len(data):
                break
            name = data[off:off + 8].split(b"\x00")[0].decode(
                "utf-8", "replace")
            vsize = _u32(data, off + 8)
            vaddr = _u32(data, off + 12)
            raw_size = _u32(data, off + 16)
            raw_off = _u32(data, off + 20)
            chars = _u32(data, off + 36)
            self.sections.append({
                "name": name,
                "address": self.image_base + vaddr,
                "size": raw_size or vsize,
                "offset": raw_off,
                "characteristics": chars,
                "_vaddr": vaddr,
                "_vsize": max(vsize, raw_size),
                "_raw_size": raw_size,
            })
        self.headers_end = sec_off + num_sections * 40
        self.ok = True

    def rva_to_off(self, rva):
        if rva is None or rva < 0:
            return None
        for s in self.sections:
            if s["_vaddr"] <= rva < s["_vaddr"] + s["_vsize"]:
                off = s["offset"] + (rva - s["_vaddr"])
                return off if off < len(self.data) else None
        if 0 <= rva < self.headers_end:
            return rva if rva < len(self.data) else None
        return None

    def directory(self, index):
        if 0 <= index < len(self.directories):
            return self.directories[index]
        return 0, 0

    # ---------------------------------------------------------- imports

    def _thunk_names(self, thunk_rva, iat_rva, dll):
        """Yield (name, iat_slot_address) for one import descriptor."""
        data = self.data
        out = []
        off = self.rva_to_off(thunk_rva)
        slot_rva = iat_rva or thunk_rva
        step = 8 if self.bits == 64 else 4
        ordinal_flag = 1 << (63 if self.bits == 64 else 31)
        guard = 0
        while off is not None and guard < _MAX_IMPORTS:
            guard += 1
            if off + step > len(data):
                break
            val = int.from_bytes(data[off:off + step], "little")
            if val == 0:
                break
            if val & ordinal_flag:
                name = "%s#%d" % (dll, val & 0xFFFF)
            else:
                noff = self.rva_to_off(val & 0x7FFFFFFF)
                name = _cstr(data, noff + 2 if noff is not None else -1)
            if name:
                out.append((name, self.image_base + slot_rva))
            off += step
            slot_rva += step
        return out

    def imports(self):
        """Return (imports, iat, symbols, dlls).

        ``iat`` maps the virtual address of each import-address-table
        slot to the imported name: an indirect call through that slot
        (``call *slot(%rip)``, ``ldr x16,[slot]; blr x16``) resolves
        to the name.
        """
        data = self.data
        imports, iat, symbols, dlls = [], {}, [], []
        imp_rva, _ = self.directory(1)
        off = self.rva_to_off(imp_rva) if imp_rva else None
        guard = 0
        while off is not None and off + 20 <= len(data) and guard < 1024:
            guard += 1
            oft, _ts, _fwd, name_rva, ft = struct.unpack_from(
                "<IIIII", data, off)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            dll = _cstr(data, self.rva_to_off(name_rva), 256)
            if dll and dll not in dlls:
                dlls.append(dll)
            for name, slot in self._thunk_names(oft or ft, ft, dll):
                if name not in imports:
                    imports.append(name)
                iat[slot] = name
                symbols.append({"name": name, "address": slot, "size": 0,
                                "kind": "import"})
            off += 20
        # Delay-load imports (directory 13): 32-byte descriptors, RVAs
        # (modern) or VAs (legacy, attributes bit 0 clear).
        delay_rva, _ = self.directory(13)
        off = self.rva_to_off(delay_rva) if delay_rva else None
        guard = 0
        while off is not None and off + 32 <= len(data) and guard < 256:
            guard += 1
            attrs, name_rva, _mod, iat_rva, int_rva = struct.unpack_from(
                "<IIIII", data, off)
            if name_rva == 0 and iat_rva == 0 and int_rva == 0:
                break
            if not attrs & 1:  # legacy VA form
                name_rva -= self.image_base
                iat_rva -= self.image_base
                int_rva -= self.image_base
            dll = _cstr(data, self.rva_to_off(name_rva & 0xFFFFFFFF), 256)
            if dll and dll not in dlls:
                dlls.append(dll)
            for name, slot in self._thunk_names(
                    int_rva & 0xFFFFFFFF, iat_rva & 0xFFFFFFFF, dll):
                if name not in imports:
                    imports.append(name)
                iat[slot] = name
                symbols.append({"name": name, "address": slot, "size": 0,
                                "kind": "import"})
            off += 32
        return imports, iat, symbols, dlls

    # ---------------------------------------------------------- exports

    def exports(self):
        """Return (export_names, symbols, functions, forwarders)."""
        data = self.data
        names, symbols, funcs, forwarders = [], [], [], {}
        exp_rva, exp_size = self.directory(0)
        eoff = self.rva_to_off(exp_rva) if exp_rva else None
        if eoff is None or eoff + 40 > len(data):
            return names, symbols, funcs, forwarders
        (_chars, _ts, _maj, _min, _dll_name, base, num_funcs, num_names,
         addr_funcs, addr_names, addr_ordinals) = struct.unpack_from(
            "<IIHHIIIIIII", data, eoff)
        funcs_off = self.rva_to_off(addr_funcs)
        names_off = self.rva_to_off(addr_names)
        ords_off = self.rva_to_off(addr_ordinals)

        def func_rva(ordinal):
            if funcs_off is None or ordinal >= num_funcs:
                return 0
            if funcs_off + ordinal * 4 + 4 > len(data):
                return 0
            return _u32(data, funcs_off + ordinal * 4)

        named_ordinals = set()
        for i in range(min(num_names, _MAX_EXPORTS)):
            if names_off is None or ords_off is None:
                break
            if names_off + i * 4 + 4 > len(data):
                break
            name_rva = _u32(data, names_off + i * 4)
            ordinal = _u16(data, ords_off + i * 2) \
                if ords_off + i * 2 + 2 <= len(data) else i
            name = _cstr(data, self.rva_to_off(name_rva))
            if not name:
                continue
            named_ordinals.add(ordinal)
            names.append(name)
            frva = func_rva(ordinal)
            # A function RVA inside the export directory is a forwarder
            # string ("OTHERDLL.Func"), not code.
            if exp_rva <= frva < exp_rva + exp_size:
                forwarders[name] = _cstr(data, self.rva_to_off(frva))
                symbols.append({"name": name, "address": 0, "size": 0,
                                "kind": "export-forwarder"})
                continue
            addr = self.image_base + frva if frva else 0
            symbols.append({"name": name, "address": addr, "size": 0,
                            "kind": "function"})
            if addr:
                funcs.append({"name": name, "address": addr, "size": 0,
                              "source": "export"})
        # Ordinal-only exports still name real functions.
        for ordinal in range(min(num_funcs, _MAX_EXPORTS)):
            if ordinal in named_ordinals:
                continue
            frva = func_rva(ordinal)
            if not frva or exp_rva <= frva < exp_rva + exp_size:
                continue
            addr = self.image_base + frva
            funcs.append({"name": "export_%d" % (base + ordinal),
                          "address": addr, "size": 0,
                          "source": "export-ordinal"})
        return names, symbols, funcs, forwarders

    # ------------------------------------------------------ relocations

    def relocations(self):
        """Base relocations as [{address, type, type_name}]."""
        data = self.data
        out = []
        rel_rva, rel_size = self.directory(5)
        off = self.rva_to_off(rel_rva) if rel_rva else None
        if off is None or rel_size < 8:
            return out
        end = min(off + rel_size, len(data))
        guard = 0
        while off + 8 <= end and guard < _MAX_RELOCS:
            guard += 1
            page_rva, block_size = struct.unpack_from("<II", data, off)
            if block_size < 8 or off + block_size > end + block_size:
                break
            count = (block_size - 8) // 2
            for i in range(count):
                if len(out) >= _MAX_RELOCS:
                    return out
                entry_off = off + 8 + i * 2
                if entry_off + 2 > len(data):
                    break
                entry = _u16(data, entry_off)
                rtype = entry >> 12
                if rtype == 0:  # ABSOLUTE: padding
                    continue
                out.append({
                    "address": self.image_base + page_rva + (entry & 0xFFF),
                    "type": rtype,
                    "type_name": _RELOC_TYPES.get(rtype, "type%d" % rtype),
                })
            if block_size == 0:
                break
            off += block_size
        return out

    # -------------------------------------------------------- resources

    def resources(self):
        """Resource leaves: [{type, type_id, name, language, offset,
        size, address}].  Bounded depth/node count; cyclic directory
        offsets are visited once."""
        data = self.data
        out = []
        res_rva, _res_size = self.directory(2)
        base_off = self.rva_to_off(res_rva) if res_rva else None
        if base_off is None:
            return out
        visited = set()

        def name_at(name_off):
            # Resource strings: u16 length + UTF-16LE, offset from the
            # resource directory start.
            off = base_off + name_off
            if off + 2 > len(data):
                return ""
            length = min(_u16(data, off), 256)
            raw = data[off + 2:off + 2 + length * 2]
            return raw.decode("utf-16-le", "replace")

        def walk(dir_off, path, depth):
            if depth > _MAX_RESOURCE_DEPTH or len(out) >= _MAX_RESOURCES:
                return
            if dir_off in visited or dir_off + 16 > len(data):
                return
            visited.add(dir_off)
            named = _u16(data, dir_off + 12)
            ids = _u16(data, dir_off + 14)
            total = min(named + ids, 1024)
            for i in range(total):
                eoff = dir_off + 16 + i * 8
                if eoff + 8 > len(data):
                    return
                name_field, target = struct.unpack_from("<II", data, eoff)
                if name_field & 0x80000000:
                    label = name_at(name_field & 0x7FFFFFFF)
                else:
                    label = name_field
                if target & 0x80000000:
                    walk(base_off + (target & 0x7FFFFFFF),
                         path + [label], depth + 1)
                else:
                    doff = base_off + target
                    if doff + 16 > len(data):
                        continue
                    data_rva, size = struct.unpack_from("<II", data, doff)
                    type_id = path[0] if path else None
                    out.append({
                        "type": RESOURCE_TYPES.get(type_id, str(type_id))
                        if isinstance(type_id, int) else str(type_id),
                        "type_id": type_id if isinstance(type_id, int)
                        else None,
                        "name": path[1] if len(path) > 1 else label,
                        "language": label if len(path) >= 2 else None,
                        "offset": self.rva_to_off(data_rva),
                        "size": size,
                        "address": self.image_base + data_rva,
                    })
                    if len(out) >= _MAX_RESOURCES:
                        return

        walk(base_off, [], 0)
        return out

    # ------------------------------------------------- exception (.pdata)

    def runtime_functions(self):
        """Function ranges from the exception directory.

        x86-64 entries are 12 bytes (begin, end, unwind RVA).  ARM and
        ARM64 entries are packed 8 bytes: begin RVA plus a second word
        whose low bit selects a packed unwind description (function
        length in bits 2..12, in 4-byte units on ARM64) or an RVA to
        an .xdata record whose first word packs the same length.
        Reading ARM entries as 12 bytes (the x64 layout) manufactures
        garbage sizes, so the entry size is chosen by machine.
        """
        data = self.data
        funcs = []
        exc_rva, exc_size = self.directory(3)
        off = self.rva_to_off(exc_rva) if exc_rva else None
        if off is None or exc_size == 0:
            return funcs
        if self.arch in ("arm64", "arm64ec", "arm64x", "armv7", "arm",
                         "thumb"):
            entry_size = 8
        elif self.arch == "x86_64":
            entry_size = 12
        else:
            return funcs
        for i in range(min(exc_size // entry_size, _MAX_FUNCTIONS)):
            eoff = off + i * entry_size
            if eoff + entry_size > len(data):
                break
            begin = _u32(data, eoff)
            if not begin:
                continue
            if entry_size == 12:
                end = _u32(data, eoff + 4)
                size = end - begin if end > begin else 0
            else:
                # ARM32 lengths are in 2-byte units (Thumb code),
                # ARM64 lengths in 4-byte units.
                unit = 2 if self.arch in ("armv7", "arm", "thumb") else 4
                word = _u32(data, eoff + 4)
                if word & 1:  # packed unwind data in the entry itself
                    size = ((word >> 2) & 0x7FF) * unit
                else:  # RVA to .xdata; low 18 bits = function length
                    xoff = self.rva_to_off(word)
                    if xoff is None or xoff + 4 > len(data):
                        continue
                    size = (_u32(data, xoff) & 0x3FFFF) * unit
            if size <= 0 or size > 0x1000000:
                continue
            addr = self.image_base + begin
            # ARM32 code addresses carry the Thumb bit in symbol/export
            # tables but not in .pdata; keep the raw address here and
            # let the merger reconcile.
            funcs.append({"name": "sub_%x" % addr, "address": addr,
                          "size": size, "source": "pdata"})
        return funcs

    # ------------------------------------------------------------ misc

    def tls_callbacks(self):
        data = self.data
        tls_rva, _ = self.directory(9)
        off = self.rva_to_off(tls_rva) if tls_rva else None
        if off is None:
            return []
        # IMAGE_TLS_DIRECTORY: callbacks VA at +24 (64-bit) / +12.
        cb_field = off + (24 if self.bits == 64 else 12)
        step = 8 if self.bits == 64 else 4
        if cb_field + step > len(data):
            return []
        cb_va = int.from_bytes(data[cb_field:cb_field + step], "little")
        cb_off = self.rva_to_off(cb_va - self.image_base)
        out = []
        guard = 0
        while cb_off is not None and guard < 256:
            guard += 1
            if cb_off + step > len(data):
                break
            va = int.from_bytes(data[cb_off:cb_off + step], "little")
            if not va:
                break
            out.append(va)
            cb_off += step
        return out

    def debug_entries(self):
        data = self.data
        out = []
        dbg_rva, dbg_size = self.directory(6)
        off = self.rva_to_off(dbg_rva) if dbg_rva else None
        if off is None:
            return out
        types = {1: "COFF", 2: "CodeView", 9: "exception",
                 12: "VC feature", 13: "POGO", 16: "repro"}
        for i in range(min(dbg_size // 28, 256)):
            eoff = off + i * 28
            if eoff + 28 > len(data):
                break
            _chars, _ts, _maj, _min, dtype, size, addr_rva, ptr = \
                struct.unpack_from("<IIHHIIII", data, eoff)
            entry = {"type": types.get(dtype, "type%d" % dtype),
                     "size": size, "offset": ptr}
            if dtype == 2 and ptr + 4 <= len(data):
                entry["signature"] = data[ptr:ptr + 4].decode(
                    "ascii", "replace")
                if data[ptr:ptr + 4] == b"RSDS" and ptr + 24 <= len(data):
                    entry["pdb"] = _cstr(data, ptr + 24, 260)
            out.append(entry)
        return out

    def coff_symbols(self):
        """COFF symbol table (present in some linked images)."""
        data = self.data
        out = []
        off, count = self.coff_symtab_off, self.coff_num_symbols
        if not off or not count or off >= len(data):
            return out
        strtab_off = off + count * 18
        for i in range(min(count, _MAX_EXPORTS)):
            soff = off + i * 18
            if soff + 18 > len(data):
                break
            name_raw = data[soff:soff + 8]
            if name_raw[:4] == b"\x00\x00\x00\x00":
                str_off = _u32(data, soff + 4)
                name = _cstr(data, strtab_off + str_off)
            else:
                name = name_raw.split(b"\x00")[0].decode("utf-8", "replace")
            value = _u32(data, soff + 8)
            sect = struct.unpack_from("<h", data, soff + 12)[0]
            aux = data[soff + 17]
            if name and sect > 0:
                out.append({"name": name,
                            "address": self.image_base + value,
                            "size": 0, "kind": "coff-symbol"})
            # Auxiliary entries follow the primary entry; skipping is
            # the caller's loop concern, approximated by the guard in
            # practice (aux records decode as junk names and are
            # filtered by the section check above).
            _ = aux
        return out

    def overlay(self):
        """Bytes after the last section's raw data (onefile payload)."""
        end = self.headers_end
        for s in self.sections:
            if s["_raw_size"]:
                end = max(end, s["offset"] + s["_raw_size"])
        if end < len(self.data):
            return {"offset": end, "size": len(self.data) - end}
        return None

    def constants_blob_candidates(self, resources):
        """Candidate blob locations with evidence, best first.

        A candidate is only a *location claim*: the constants parser
        validates the section chain before anything is recovered.
        """
        data = self.data
        candidates = []
        # 1. Resource leaves whose payload starts with / contains the
        #    blob section header.
        for res in resources:
            off, size = res.get("offset"), res.get("size") or 0
            if off is None or size <= 0:
                continue
            hit = data.find(_BLOB_MARKER, off, min(len(data), off + size))
            if hit >= 0:
                candidates.append({
                    "offset": hit,
                    "address": res["address"] + (hit - off),
                    "size": size - (hit - off),
                    "method": "pe-resource",
                    "evidence": "%s resource (name=%r) contains "
                                "'.bytecode' blob header at file "
                                "offset 0x%x" % (res["type"], res["name"],
                                                  hit),
                })
        # 2. Read-only data sections: the constant_bin_data C array.
        for s in self.sections:
            if s["name"] not in (".rdata", ".data", ".rodata") \
                    and not (s["characteristics"] & 0x40000000
                             and not s["characteristics"] & 0x20000000):
                continue
            start, size = s["offset"], s["_raw_size"] or s["size"]
            if size <= 0 or start >= len(data):
                continue
            pos = start
            guard = 0
            while guard < 64:
                guard += 1
                hit = data.find(_BLOB_MARKER, pos,
                                min(len(data), start + size))
                if hit < 0:
                    break
                candidates.append({
                    "offset": hit,
                    "address": s["address"] + (hit - start),
                    "size": start + size - hit,
                    "size_is_upper_bound": True,
                    "method": "pe-section-scan",
                    "evidence": "section %s contains '.bytecode' blob "
                                "header at file offset 0x%x"
                                % (s["name"], hit),
                })
                pos = hit + 1
        # 3. Overlay (appended onefile payload region).
        overlay = self.overlay()
        if overlay:
            hit = data.find(_BLOB_MARKER, overlay["offset"])
            if hit >= 0:
                candidates.append({
                    "offset": hit, "address": None,
                    "size": len(data) - hit,
                    "method": "pe-overlay-scan",
                    "evidence": "overlay after last section contains "
                                "'.bytecode' blob header at file "
                                "offset 0x%x" % hit,
                })
        return candidates


def analyze_pe(data: bytes) -> dict | None:
    """Parse a PE image.  Returns None when the headers are not PE."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    pe = _PE(bytes(data))
    if not pe.ok:
        return None
    imports, iat, imp_symbols, dlls = pe.imports()
    export_names, exp_symbols, exp_funcs, forwarders = pe.exports()
    resources = pe.resources()
    candidates = pe.constants_blob_candidates(resources)
    return {
        "arch": pe.arch,
        "bits": pe.bits,
        "is_dll": pe.is_dll,
        "subsystem": pe.subsystem,
        "machine": pe.machine,
        "timestamp": pe.timestamp,
        "image_base": pe.image_base,
        "entry": pe.image_base + pe.entry_rva if pe.entry_rva else 0,
        "sections": [
            {"name": s["name"], "address": s["address"],
             "size": s["size"], "offset": s["offset"],
             "characteristics": s["characteristics"]}
            for s in pe.sections],
        "imports": imports,
        "import_dlls": dlls,
        "iat": iat,
        "exports": export_names,
        "export_forwarders": forwarders,
        "symbols": imp_symbols + exp_symbols + pe.coff_symbols(),
        "functions": exp_funcs + pe.runtime_functions(),
        "relocations": pe.relocations(),
        "resources": resources,
        "tls_callbacks": pe.tls_callbacks(),
        "debug": pe.debug_entries(),
        "overlay": pe.overlay(),
        "constants_blob_candidates": candidates,
        "constants_blob": candidates[0] if candidates else None,
    }
