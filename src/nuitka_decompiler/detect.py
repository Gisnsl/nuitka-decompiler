"""Format and Nuitka detection.

Pure stdlib.  Detection is evidence based: every positive claim in the
result is backed by a concrete marker found in the bytes (or in the file
name for the Python version), and the evidence strings say exactly what
was found and where.  A plain ``PyInit_*`` export is *not* treated as
Nuitka evidence on its own, because any CPython extension module has one.
"""

from __future__ import annotations

import re
import struct

__all__ = ["detect_format", "canonical_arch"]

# Canonical architecture names used across the project reports.
# ``arch`` keeps the historical spellings other stages match on
# (arm64/arm/armv7); ``arch_canonical`` is the unambiguous name.
_CANONICAL = {
    "arm64": "aarch64", "arm64ec": "aarch64", "arm64x": "aarch64",
    "arm": "arm32", "armv7": "arm32", "thumb": "arm32",
    "x86": "x86", "x86_64": "x86_64",
}


def canonical_arch(arch: str) -> str:
    return _CANONICAL.get(arch, arch)


# Scanning bounds: never walk an unbounded amount of attacker-controlled
# data looking for markers.  Markers that matter live in headers, symbol
# tables and read-only data, all of which are inside this window for any
# realistic binary; the onefile tail check looks at the file end instead.
_MAX_SCAN = 128 * 1024 * 1024

_ELF_MACHINES = {
    3: "x86",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    40: "arm",
    50: "ia64",
    62: "x86_64",
    75: "vax",
    88: "m88k",
    164: "arc",
    165: "arc64",
    183: "arm64",
    188: "tilepro",
    191: "tilegx",
    195: "arcv2",
    243: "riscv",
    247: "bpf",
    252: "csky",
}

_PE_MACHINES = {
    0x014C: "x86",
    0x01C0: "arm",
    0x01C4: "armv7",
    0x01F0: "ppc",
    0x0200: "ia64",
    0x8664: "x86_64",
    0xAA64: "arm64",
    0xA64E: "arm64x",
    0x01C2: "thumb",
    0xA641: "arm64ec",
    0x5064: "riscv64",
    0x6232: "loongarch32",
    0x6264: "loongarch64",
}

_MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    18: "ppc",
    0x01000012: "ppc64",
}

# Strong markers: strings that Nuitka's runtime / generated code embeds
# and that do not occur in hand-written or otherwise-compiled extensions.
_STRONG_MARKERS = [
    (b"__nuitka_version__", "string '__nuitka_version__'"),
    (b"__nuitka_keep_alive__", "string '__nuitka_keep_alive__'"),
    (b"nuitka_module_loader", "string 'nuitka_module_loader'"),
    (b"nuitka_resource_reader", "string 'nuitka_resource_reader'"),
    (b"is not writable in Nuitka", "error text 'is not writable in Nuitka'"),
    (b"not writable in Nuitka", "error text 'not writable in Nuitka'"),
    (b"raise a Nuitka issue", "error text 'raise a Nuitka issue'"),
    (b"NUITKA_ONEFILE", "string 'NUITKA_ONEFILE'"),
    (b"onefile_{PID}", "onefile temp-dir spec 'onefile_{PID}...'"),
    (b"LOAD_MODULE_CONSTANTS_BLOB", "symbol 'LOAD_MODULE_CONSTANTS_BLOB'"),
    (b"LOAD_DIRECT_CONSTANTS_BLOB", "symbol 'LOAD_DIRECT_CONSTANTS_BLOB'"),
    (b"$$$function__", "generated symbol pattern '$$$function__'"),
    (b"$$$module__", "generated symbol pattern '$$$module__'"),
    (b"compiled_module", "string 'compiled_module'"),
]

# Medium markers: characteristic of Nuitka output but conceivable in
# other code that mimics CPython internals; two independent ones are
# required before claiming Nuitka.
_MEDIUM_MARKERS = [
    (b"__compiled__", "string '__compiled__'"),
    (b"__compiled_constant__", "string '__compiled_constant__'"),
    (b"compiled_function", "string 'compiled_function'"),
    (b"compiled_method", "string 'compiled_method'"),
    (b"compiled_generator", "string 'compiled_generator'"),
    (b"compiled_frame", "string 'compiled_frame'"),
    (b"compiled_cell", "string 'compiled_cell'"),
    (b"Nuitka: ", "message prefix 'Nuitka: '"),
    (b"nuitka_distribution", "string 'nuitka_distribution'"),
    (b"IMPORT_COMPILED_MODULE", "symbol 'IMPORT_COMPILED_MODULE'"),
    (b"LOOKUP_ATTRIBUTE", "symbol 'LOOKUP_ATTRIBUTE'"),
    (b"MAKE_FUNCTION_FRAME", "symbol 'MAKE_FUNCTION_FRAME'"),
]


def _u16(data: bytes, off: int, endian: str) -> int:
    return struct.unpack_from(endian + "H", data, off)[0]


def _u32(data: bytes, off: int, endian: str) -> int:
    return struct.unpack_from(endian + "I", data, off)[0]


def _detect_elf(data: bytes) -> dict | None:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    ei_data = data[5]
    bits = 64 if ei_class == 2 else 32 if ei_class == 1 else 0
    endian = "little" if ei_data == 1 else "big" if ei_data == 2 else "unknown"
    arch = "unknown"
    elf_type = None
    machine = None
    if endian in ("little", "big"):
        e = "<" if endian == "little" else ">"
        elf_type = _u16(data, 16, e)
        machine = _u16(data, 18, e)
        arch = _ELF_MACHINES.get(machine, "unknown(%d)" % machine)
        if arch == "riscv" and bits == 64:
            arch = "riscv64"
        elif arch == "riscv" and bits == 32:
            arch = "riscv32"
    kinds = {1: "relocatable", 2: "executable", 3: "shared-object",
             4: "core"}
    return {"format": "ELF", "arch": arch, "bits": bits, "endian": endian,
            "machine": machine, "elf_type": elf_type,
            "container_kind": kinds.get(elf_type)}


def _detect_pe(data: bytes) -> dict | None:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe_off = _u32(data, 0x3C, "<")
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return None
    machine = _u16(data, pe_off + 4, "<")
    characteristics = _u16(data, pe_off + 22, "<")
    magic = _u16(data, pe_off + 24, "<")
    bits = 64 if magic == 0x20B else 32 if magic == 0x10B else 0
    arch = _PE_MACHINES.get(machine, "unknown(0x%04x)" % machine)
    is_dll = bool(characteristics & 0x2000)
    return {"format": "PE", "arch": arch, "bits": bits, "endian": "little",
            "machine": machine, "is_dll": is_dll,
            "container_kind": "dll" if is_dll else "executable"}


def _detect_macho(data: bytes) -> dict | None:
    if len(data) < 4:
        return None
    magic = data[:4]
    # Thin Mach-O magics, as stored in file order.
    thin = {
        b"\xfe\xed\xfa\xce": ("big", 32),
        b"\xce\xfa\xed\xfe": ("little", 32),
        b"\xfe\xed\xfa\xcf": ("big", 64),
        b"\xcf\xfa\xed\xfe": ("little", 64),
    }
    if magic in thin:
        endian, bits = thin[magic]
        if len(data) < 8:
            return {"format": "Mach-O", "arch": "unknown", "bits": bits,
                    "endian": endian}
        cpu = _u32(data, 4, "<" if endian == "little" else ">")
        arch = _MACHO_CPUS.get(cpu, "unknown(0x%08x)" % cpu)
        filetype = _u32(data, 12, "<" if endian == "little" else ">") \
            if len(data) >= 16 else None
        kinds = {1: "object", 2: "executable", 6: "dylib", 8: "bundle"}
        return {"format": "Mach-O", "arch": arch, "bits": bits,
                "endian": endian, "machine": cpu,
                "container_kind": kinds.get(filetype)}
    # Fat / universal binaries: header is always big-endian.  Every
    # slice is listed; ``arch``/``bits`` describe the first slice,
    # which is the one native analysis reads.
    if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        fat64 = magic == b"\xca\xfe\xba\xbf"
        bits = 64 if fat64 else 32
        arch = "unknown"
        slices = []
        if len(data) >= 8:
            nfat = min(_u32(data, 4, ">"), 32)
            entry = 32 if fat64 else 20
            for i in range(nfat):
                off = 8 + i * entry
                if off + entry > len(data):
                    break
                cpu = _u32(data, off, ">")
                sarch = _MACHO_CPUS.get(cpu, "unknown(0x%08x)" % cpu)
                if fat64:
                    soff = struct.unpack_from(">Q", data, off + 8)[0]
                    ssize = struct.unpack_from(">Q", data, off + 16)[0]
                else:
                    soff = _u32(data, off + 8, ">")
                    ssize = _u32(data, off + 12, ">")
                slices.append({"arch": sarch,
                               "arch_canonical": canonical_arch(sarch),
                               "offset": soff, "size": ssize})
            if slices:
                arch = slices[0]["arch"]
                if arch in ("arm64", "x86_64", "ppc64"):
                    bits = 64
        # The fat header is big-endian, but the slice we analyze is
        # not: report the first slice's endianness so downstream
        # parsers (constants blob) read it correctly.
        slice_endian = "little" if arch in (
            "arm64", "x86_64", "x86", "arm") else "big"
        return {"format": "Mach-O", "arch": arch, "bits": bits,
                "endian": slice_endian, "slices": slices,
                "container_kind": "fat"}
    return None


def _onefile_evidence(data: bytes) -> str | None:
    """Check the appended onefile payload at the file tail.

    Layout (overlay form): the last 8 bytes are the little-endian payload
    size, and the payload itself begins with the ``KA`` marker followed
    by a compression-type byte.  Both facts must hold; a stray ``KA``
    somewhere in the file proves nothing.
    """
    if len(data) < 16:
        return None
    payload_size = struct.unpack_from("<Q", data, len(data) - 8)[0]
    if payload_size == 0 or payload_size >= len(data) - 8:
        return None
    start = len(data) - 8 - payload_size
    if data[start:start + 2] == b"KA":
        return ("onefile payload: 'KA' marker at offset 0x%x, "
                "payload size %d from trailing u64" % (start, payload_size))
    return None


def _python_version(data: bytes, path: str) -> tuple[str | None, str | None]:
    """Best-effort CPython version, always with its source named."""
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    m = re.search(r"cpython-3(\d{1,2})(?:[.\-_]|$)", name)
    if m:
        return "3." + m.group(1), "file name '%s'" % name
    m = re.search(r"python3(\d{1,2})\.dll", name, re.IGNORECASE)
    if m:
        return "3." + m.group(1), "file name '%s'" % name
    m = re.search(r"\.cp3(\d{1,2})[\-.]", name)
    if m:
        return "3." + m.group(1), "file name '%s'" % name
    m = re.search(r"\.cp3(\d{1,2})-", name)
    if m:
        return "3." + m.group(1), "file name '%s'" % name

    scan = data[:_MAX_SCAN]
    for pat, label in (
        (rb"python3(\d{1,2})\.dll", "imported 'python3%s.dll'"),
        (rb"libpython3\.(\d{1,2})", "linked 'libpython3.%s'"),
        (rb"cpython-3(\d{1,2})[\-.]", "embedded 'cpython-3%s' tag"),
        (rb"Python 3\.(\d{1,2})\.\d+", "embedded 'Python 3.%s.x' banner"),
    ):
        m = re.search(pat, scan, re.IGNORECASE)
        if m:
            minor = m.group(1).decode("ascii", "replace")
            return "3." + minor, label % minor
    return None, None


def detect_format(data: bytes, path: str = "") -> dict:
    """Identify the container format and whether it was built by Nuitka.

    Returns a dict with keys ``format`` ("ELF" | "PE" | "Mach-O" |
    "unknown"), ``arch``, ``bits``, ``endian``, ``is_nuitka``,
    ``nuitka_evidence`` (human-readable, offset-bearing strings),
    ``is_onefile`` and ``python_version`` (``"3.12"`` style or None).
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    data = bytes(data)

    info = (_detect_elf(data) or _detect_pe(data) or _detect_macho(data)
            or {"format": "unknown", "arch": "unknown", "bits": 0,
                "endian": "unknown"})

    scan = data[:_MAX_SCAN]
    evidence: list[str] = []
    strong = 0
    medium = 0
    for marker, label in _STRONG_MARKERS:
        off = scan.find(marker)
        if off >= 0:
            strong += 1
            evidence.append("%s at offset 0x%x" % (label, off))
    for marker, label in _MEDIUM_MARKERS:
        off = scan.find(marker)
        if off >= 0:
            medium += 1
            evidence.append("%s at offset 0x%x" % (label, off))

    onefile = _onefile_evidence(data)
    is_onefile = onefile is not None
    if onefile:
        strong += 1
        evidence.append(onefile)

    is_nuitka = strong >= 1 or medium >= 2

    version, version_source = _python_version(data, path or "")
    if version and version_source:
        evidence.append("python_version %s from %s" % (version, version_source))

    info["arch_canonical"] = canonical_arch(info.get("arch", "unknown"))
    info.update({
        "is_nuitka": bool(is_nuitka),
        "nuitka_evidence": evidence,
        "is_onefile": bool(is_onefile),
        "python_version": version,
    })
    return info
