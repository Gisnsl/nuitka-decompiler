"""Locate and decode the Nuitka constants blob inside a compiled binary.

The format below was established from the format specification shipped with
Nuitka (``constants_blob_spec.h``), its data-composer tool and its C blob
reader, and verified byte-for-byte against a real 4.4.4 fixture.  This is an
independent implementation written from those format facts; no upstream code
is included.

Blob layout (the ``constant_bin_data`` array embedded in the binary)::

    blob    := section+
    section := name "\\0"  uint32 payload_size  payload[payload_size]
    payload := uint16 count  value[count]  "."        (0x2e end marker)

All fixed-size integers and doubles use the target's native byte order
(little-endian on x86/x86-64/ARM64 in practice; pass ``fmt`` with
``{"endian": "big"}`` for a big-endian target).  There is no global header,
magic or CRC in the versions examined (4.4.4 fixture, 4.5rc5 sources); the
first section is normally ``.bytecode``, followed by the global section with
the empty name ``""`` and one section per compiled module, named after the
module (e.g. ``sample_app`` or ``__main__``).  A ``.files`` section may also
appear.  An experimental "direct" variant stores a single payload without
the name/size header; :func:`parse_constants_blob` accepts that too.

Each value is a one-byte tag followed by a tag-specific body.  Variable
length integers are unsigned LEB128 (7 bits per byte, low group first).
Tag summary (see ``_Reader.read_value`` for the exact bodies):

    p previous sibling value      n None        t True       F False
    T tuple   L list   D dict   N dict (str keys)   U empty dict
    S set     P frozenset       e/R frozendict (Python 3.15+)
    l/q small int +/-           g/G large int +/- (31-bit parts)
    i/I legacy int +/-          f float64     Z special float (0/nan/inf)
    j complex (2x float64)      J complex from two float values
    s empty str   w 1-byte str  u str utf8 NUL-terminated
    v str utf8 length-prefixed  a attribute name (str, NUL-terminated)
    c bytes NUL-terminated      b bytes length-prefixed   d 1-byte bytes
    B bytearray                 : slice       ; range
    M builtin anonymous type    Q builtin special (Ellipsis/...)
    O builtin by name           E builtin exception by name
    X raw blob data (bytes)     A generic alias   H union type
    C code object   K module code   W class code   Y genexpr code
    . end of section

Dict entries are stored as all keys first, then all values; the stored
dict length is ``len - 1`` (empty dicts use tag ``U``), while frozendict
stores the plain length.  Code objects store flags (LEB128), name, line
number minus one, variable names and argument count, with optional
qualname prefix, free-variable names and kw-only/pos-only counts gated by
flag bits; module/class/genexpr variants omit the fields that are fixed
for them.  A code object's filename is *not* stored in the blob, so
``CodeRecord.filename`` is always ``None`` here.
"""

from __future__ import annotations

import builtins
import math
import re
import struct
import types
from dataclasses import dataclass, field

__all__ = [
    "BlobData",
    "CodeRecord",
    "DictRecord",
    "FrozenDict",
    "GenericAliasRecord",
    "SetRecord",
    "UnionRecord",
    "UnknownConstant",
    "find_constants_blob",
    "iter_constant_strings",
    "locate_and_parse",
    "parse_constants_blob",
]

# Hard bounds so hostile/corrupt input cannot hang or exhaust memory.
MAX_SECTIONS = 100_000
MAX_SECTION_NAME = 4096
MAX_VALUES_PER_SECTION = 4_000_000
MAX_DEPTH = 100
MAX_CONTAINER_ITEMS = 4_000_000
MAX_LONG_PARTS = 40_000  # 31-bit parts -> ~1.24M bits, far beyond real use
MAX_SCAN_CANDIDATES = 20_000

_SECTION_NAME_RE = re.compile(rb"[A-Za-z_.][A-Za-z0-9_.]{0,1023}\x00")
_BYTECODE_MARKER = b".bytecode\x00"


@dataclass
class UnknownConstant:
    """A constant whose tag (or payload) this decoder cannot materialise."""

    tag: str
    raw: bytes = b""
    reason: str = ""


@dataclass
class CodeRecord:
    """A code-object constant recovered from the blob.

    ``filename`` is not stored in the blob format and is therefore always
    ``None``.  ``arg_names`` holds the full variable-name tuple as stored
    (arguments first, then locals); ``arg_count`` says how many of them are
    positional parameters.  ``flags`` is the raw blob flag word;
    ``flag_names`` decodes the known bits.  ``kind`` is one of
    ``"function"``, ``"class"``, ``"module"`` or ``"genexpr"``;
    ``code_kind`` refines functions to ``"normal"``, ``"generator"``,
    ``"coroutine"`` or ``"asyncgen"``.
    """

    name: str = ""
    qualname: str = ""
    filename: str | None = None
    line: int = 0
    arg_names: tuple = ()
    flags: int = 0
    kind: str = "function"
    arg_count: int = 0
    kw_only_count: int = 0
    pos_only_count: int = 0
    free_vars: tuple = ()
    code_kind: str = "normal"
    flag_names: tuple = field(default_factory=tuple)


class BlobData(bytes):
    """Raw blob payload (tag ``X``), e.g. marshalled bytecode.

    A ``bytes`` subclass so callers can treat it as plain bytes while still
    distinguishing it from an ordinary bytes constant.
    """

    __slots__ = ()


class FrozenDict(dict):
    """Marker subclass for frozendict constants on hosts without frozendict."""


@dataclass
class DictRecord:
    """Fallback for a dict whose keys are unhashable on this host."""

    items: list = field(default_factory=list)


@dataclass
class SetRecord:
    """Fallback for a set/frozenset with unhashable elements."""

    items: list = field(default_factory=list)
    frozen: bool = False


@dataclass
class GenericAliasRecord:
    """Fallback for a generic alias that cannot be constructed here."""

    origin: object = None
    args: object = None


@dataclass
class UnionRecord:
    """Fallback for a union type that cannot be constructed here."""

    args: object = None


class _BlobError(Exception):
    """Named, recoverable decoding failure."""


# Code-object flag bits (fixed assignments in the format specification).
_CODE_FLAG_NAMES = (
    (0x0001, "qualname"),
    (0x0002, "free_vars"),
    (0x0004, "kw_only"),
    (0x0008, "pos_only"),
    (0x0040, "optimized"),
    (0x0080, "newlocals"),
    (0x0100, "varargs"),
    (0x0200, "varkeywords"),
    (0x0400, "future_division"),
    (0x0800, "future_unicode_literals"),
    (0x1000, "future_print_function"),
    (0x2000, "future_absolute_import"),
    (0x4000, "future_generator_stop"),
    (0x8000, "future_annotations"),
    (0x10000, "future_barry_as_bdfl"),
    (0x20000, "nofree"),
)
_CODE_KIND_MASK = 0x30
_CODE_KINDS = {0x00: "normal", 0x10: "generator", 0x20: "coroutine", 0x30: "asyncgen"}

_FLOAT_SPECIALS = {
    0: 0.0,
    1: -0.0,
    2: math.nan,
    3: -math.nan,
    4: math.inf,
    5: -math.inf,
}

# Tag 'M' anonymous builtin types, by index (Python 3 numbering).
_ANON_BUILTINS = {
    0: type(None),
    1: type(Ellipsis),
    2: type(NotImplemented),
    3: types.FunctionType,
    4: types.GeneratorType,
    5: types.BuiltinFunctionType,
    6: types.CodeType,
    7: types.ModuleType,
}
if hasattr(types, "UnionType"):
    _ANON_BUILTINS[10] = types.UnionType

_NO_PREVIOUS = object()


class _Reader:
    """Bounded cursor over one section payload."""

    __slots__ = ("data", "pos", "end", "endian", "budget")

    def __init__(self, data: bytes, start: int, end: int, endian: str = "little"):
        self.data = data
        self.pos = start
        self.end = end
        self.endian = endian
        self.budget = MAX_VALUES_PER_SECTION

    # -- primitives ------------------------------------------------------
    def _need(self, count: int, what: str) -> None:
        if count < 0 or self.pos + count > self.end:
            raise _BlobError(
                "truncated_%s: need %d bytes at %d, section ends at %d"
                % (what, count, self.pos, self.end)
            )

    def read_bytes(self, count: int, what: str = "bytes") -> bytes:
        self._need(count, what)
        chunk = self.data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def read_varlen(self) -> int:
        result = 0
        shift = 0
        for _ in range(10):  # uint64 needs at most 10 LEB128 bytes
            self._need(1, "varlen")
            byte = self.data[self.pos]
            self.pos += 1
            result |= (byte & 0x7F) << shift
            if byte < 0x80:
                if result >= 1 << 64:
                    raise _BlobError("varlen_overflow: value exceeds uint64")
                return result
            shift += 7
        raise _BlobError("varlen_too_long: more than 10 bytes")

    def read_cstring(self, what: str = "cstring") -> bytes:
        nul = self.data.find(b"\x00", self.pos, self.end)
        if nul < 0:
            raise _BlobError("unterminated_%s at %d" % (what, self.pos))
        chunk = self.data[self.pos : nul]
        self.pos = nul + 1
        return chunk

    def read_text(self, raw: bytes) -> str:
        try:
            return raw.decode("utf-8", "surrogatepass")
        except UnicodeDecodeError as exc:
            # Invalid UTF-8 means a false blob candidate or a corrupt
            # section; surface it as a named, recoverable blob error
            # instead of crashing the scan.
            raise _BlobError("invalid_utf8_text: %s" % exc)

    def read_count(self, what: str) -> int:
        count = self.read_varlen()
        # Every element costs at least its tag byte, so a count larger than
        # the remaining payload can never be satisfied.
        if count > MAX_CONTAINER_ITEMS or count > (self.end - self.pos) + 1:
            raise _BlobError(
                "implausible_%s_count: %d with %d bytes left"
                % (what, count, self.end - self.pos)
            )
        return count

    # -- values ----------------------------------------------------------
    def read_values(self, count: int, depth: int) -> list:
        values = []
        previous = _NO_PREVIOUS
        for _ in range(count):
            value = self.read_value(depth, previous)
            values.append(value)
            previous = value
        return values

    def read_value(self, depth: int = 0, previous=_NO_PREVIOUS):
        if depth > MAX_DEPTH:
            raise _BlobError("nesting_too_deep: depth > %d" % MAX_DEPTH)
        self.budget -= 1
        if self.budget < 0:
            raise _BlobError(
                "value_budget_exceeded: more than %d values in section"
                % MAX_VALUES_PER_SECTION
            )
        self._need(1, "tag")
        tag_byte = self.data[self.pos]
        self.pos += 1
        tag = chr(tag_byte)

        if tag == "p":
            if previous is _NO_PREVIOUS:
                raise _BlobError("previous_without_predecessor at %d" % (self.pos - 1))
            return previous
        if tag == "n":
            return None
        if tag == "t":
            return True
        if tag == "F":
            return False
        if tag == "T":
            return tuple(self.read_values(self.read_count("tuple"), depth + 1))
        if tag == "L":
            return self.read_values(self.read_count("list"), depth + 1)
        if tag == "U":
            return {}
        if tag in ("D", "N", "e", "R"):
            return self._read_dict(tag, depth)
        if tag in ("S", "P"):
            items = self.read_values(self.read_count("set"), depth + 1)
            try:
                return set(items) if tag == "S" else frozenset(items)
            except TypeError:
                return SetRecord(items=items, frozen=(tag == "P"))
        if tag in ("l", "i"):
            return self.read_varlen()
        if tag in ("q", "I"):
            return -self.read_varlen()
        if tag in ("g", "G"):
            return self._read_large_int(negative=(tag == "G"))
        if tag == "f":
            return struct.unpack(
                ("<" if self.endian == "little" else ">") + "d",
                self.read_bytes(8, "float"),
            )[0]
        if tag == "Z":
            code = self.read_bytes(1, "float_special")[0]
            if code not in _FLOAT_SPECIALS:
                return UnknownConstant(tag, bytes([code]), "bad_float_special_code")
            return _FLOAT_SPECIALS[code]
        if tag == "j":
            fmt = ("<" if self.endian == "little" else ">") + "dd"
            real, imag = struct.unpack(fmt, self.read_bytes(16, "complex"))
            return complex(real, imag)
        if tag == "J":
            parts = self.read_values(2, depth + 1)
            if all(isinstance(p, (int, float)) and not isinstance(p, bool) for p in parts):
                return complex(float(parts[0]), float(parts[1]))
            return UnknownConstant(tag, b"", "complex_special_non_numeric_parts")
        if tag == "s":
            return ""
        if tag == "w":
            return self.read_text(self.read_bytes(1, "text_single"))
        if tag in ("u", "a"):
            return self.read_text(self.read_cstring("text"))
        if tag == "v":
            size = self.read_varlen()
            return self.read_text(self.read_bytes(size, "text"))
        if tag == "c":
            return self.read_cstring("bytes")
        if tag == "d":
            return self.read_bytes(1, "bytes_single")
        if tag == "b":
            size = self.read_varlen()
            return self.read_bytes(size, "bytes")
        if tag == "B":
            size = self.read_varlen()
            return bytearray(self.read_bytes(size, "bytearray"))
        if tag == ":":
            start, stop, step = self.read_values(3, depth + 1)
            return slice(start, stop, step)
        if tag == ";":
            start, stop, step = self.read_values(3, depth + 1)
            try:
                return range(start, stop, step)
            except (TypeError, ValueError) as exc:
                return UnknownConstant(tag, b"", "invalid_range: %s" % exc)
        if tag == "X":
            size = self.read_varlen()
            return BlobData(self.read_bytes(size, "blob_data"))
        if tag == "M":
            index = self.read_bytes(1, "builtin_anon")[0]
            if index in _ANON_BUILTINS:
                return _ANON_BUILTINS[index]
            return UnknownConstant(tag, bytes([index]), "unknown_anon_builtin_index")
        if tag == "Q":
            index = self.read_bytes(1, "builtin_special")[0]
            if index == 0:
                return Ellipsis
            if index == 1:
                return NotImplemented
            # Index 2 is the *target* interpreter's sys.version_info, which
            # cannot be known from the blob alone.
            return UnknownConstant(tag, bytes([index]), "target_sys_version_info")
        if tag in ("O", "E"):
            name = self.read_cstring("builtin_name").decode("utf-8", "replace")
            value = getattr(builtins, name, None) if name.isidentifier() else None
            if value is None:
                return UnknownConstant(tag, name.encode(), "unknown_builtin_name")
            return value
        if tag == "A":
            origin, args = self.read_values(2, depth + 1)
            try:
                return types.GenericAlias(origin, args)
            except Exception:
                return GenericAliasRecord(origin=origin, args=args)
        if tag == "H":
            args = self.read_value(depth + 1)
            try:
                result = args[0]
                for extra in args[1:]:
                    result = result | extra
                return result
            except Exception:
                return UnionRecord(args=args)
        if tag in ("C", "K", "W", "Y"):
            return self._read_code_object(tag, depth)
        if tag == ".":
            raise _BlobError("unexpected_end_marker at %d" % (self.pos - 1))
        # Unknown tag: its body length is unknowable, so the section cannot
        # be resynchronised.  Surface it as a named error for the caller.
        raise _BlobError("unknown_tag_%r at %d" % (tag, self.pos - 1))

    def _read_dict(self, tag: str, depth: int):
        frozen = tag in ("e", "R")
        # Plain dicts store len-1 (empty uses tag 'U'); frozendicts store len.
        count = self.read_count("dict") + (0 if frozen else 1)
        keys = self.read_values(count, depth + 1)
        values = self.read_values(count, depth + 1)
        items = list(zip(keys, values))
        try:
            result = dict(items)
        except TypeError:
            return DictRecord(items=items)
        if frozen:
            frozen_type = getattr(builtins, "frozendict", None)
            if frozen_type is not None:
                try:
                    return frozen_type(result)
                except Exception:
                    pass
            return FrozenDict(result)
        return result

    def _read_large_int(self, negative: bool) -> int:
        parts = self.read_varlen()
        if parts > MAX_LONG_PARTS:
            raise _BlobError("implausible_large_int_parts: %d" % parts)
        value = 0
        for _ in range(parts):
            value = (value << 31) | self.read_varlen()
        return -value if negative else value

    def _read_code_object(self, tag: str, depth: int) -> CodeRecord:
        flags = self.read_varlen()
        kind = {"C": "function", "K": "module", "W": "class", "Y": "genexpr"}[tag]
        record = CodeRecord(
            flags=flags,
            kind=kind,
            code_kind=_CODE_KINDS.get(flags & _CODE_KIND_MASK, "normal"),
            flag_names=tuple(name for bit, name in _CODE_FLAG_NAMES if flags & bit),
        )
        previous = _NO_PREVIOUS
        if kind == "module":
            record.name = "<module>"
            record.qualname = "<module>"
            record.line = 1
            return record
        if kind == "genexpr":
            record.name = "<genexpr>"
            record.arg_count = 1
        else:
            record.name = self.read_value(depth + 1, previous)
            previous = record.name
            if not isinstance(record.name, str):
                raise _BlobError("code_object_name_not_text: %r" % (record.name,))
        record.line = self.read_varlen() + 1
        var_names = self.read_value(depth + 1, previous)
        previous = var_names
        record.arg_names = tuple(var_names) if isinstance(var_names, (tuple, list)) else ()
        if kind == "function":
            record.arg_count = self.read_varlen()
        record.qualname = record.name
        if flags & 0x0001:  # qualname prefix (name itself not repeated)
            prefix = self.read_value(depth + 1, previous)
            previous = prefix
            if isinstance(prefix, str) and prefix:
                record.qualname = prefix + "." + record.name
        if flags & 0x0002:  # free variable names
            free_vars = self.read_value(depth + 1, previous)
            previous = free_vars
            record.free_vars = (
                tuple(free_vars) if isinstance(free_vars, (tuple, list)) else ()
            )
        if flags & 0x0004:  # kw-only count stored minus one
            record.kw_only_count = self.read_varlen() + 1
        if flags & 0x0008:  # pos-only count stored minus one
            record.pos_only_count = self.read_varlen() + 1
        return record


def _parse_section_payload(
    data: bytes, start: int, size: int, endian: str
) -> tuple[int, list, list[str], bool]:
    """Parse one payload; return (count, constants, errors, exact)."""
    errors: list[str] = []
    constants: list = []
    if size < 3:  # uint16 count + end marker at minimum
        return 0, constants, ["section_payload_too_small: %d bytes" % size], False
    count = int.from_bytes(data[start : start + 2], endian)
    reader = _Reader(data, start + 2, start + size, endian)
    previous = _NO_PREVIOUS
    try:
        for _ in range(count):
            value = reader.read_value(0, previous)
            constants.append(value)
            previous = value
    except _BlobError as exc:
        errors.append(str(exc))
        return count, constants, errors, False
    except RecursionError:
        errors.append("nesting_too_deep: recursion limit")
        return count, constants, errors, False
    # After exactly `count` values the payload must end with '.'.
    if reader.pos != start + size - 1 or data[reader.pos : reader.pos + 1] != b".":
        errors.append(
            "section_end_mismatch: values end at %d, payload ends at %d"
            % (reader.pos, start + size)
        )
        return count, constants, errors, False
    return count, constants, errors, True


def _parse_blob_at(
    data: bytes, offset: int, endian: str, strict: bool
) -> tuple[list[dict], int] | None:
    """Parse a section chain at ``offset``.

    Returns ``(sections, end_offset)`` or ``None`` if no section parses.
    In strict mode every section must decode exactly and the chain stops
    at the first byte that cannot start another valid section.
    """
    sections: list[dict] = []
    pos = offset
    seen_names = set()
    while pos < len(data) and len(sections) < MAX_SECTIONS:
        nul = data.find(b"\x00", pos, min(len(data), pos + MAX_SECTION_NAME))
        if nul < 0:
            break
        raw_name = data[pos:nul]
        if raw_name and not re.fullmatch(rb"[A-Za-z_.][A-Za-z0-9_.]*", raw_name):
            break
        if nul + 5 > len(data):
            break
        size = int.from_bytes(data[nul + 1 : nul + 5], endian)
        payload_start = nul + 5
        if size < 3 or payload_start + size > len(data):
            break
        name = raw_name.decode("utf-8", "replace")
        count, constants, errors, exact = _parse_section_payload(
            data, payload_start, size, endian
        )
        if strict and not exact:
            break
        if name in seen_names and strict:
            break
        seen_names.add(name)
        sections.append(
            {
                "name": name,
                "offset": pos,
                "size": size,
                "total_size": (payload_start + size) - pos,
                "data_offset": payload_start,
                "count": count,
                "constants": constants,
                "errors": errors,
            }
        )
        pos = payload_start + size
        if errors:
            break
    if not sections:
        return None
    return sections, pos


def parse_constants_blob(blob: bytes, endian: str = "little") -> list[dict]:
    """Decode a constants blob into a list of section dicts.

    Each section is ``{"name", "offset", "size", "count", "constants",
    "errors"}`` (plus ``total_size``/``data_offset`` extras), where
    ``offset`` is relative to the start of ``blob`` and ``size`` is the
    payload size excluding the name/size header.  Values are real Python
    objects; code objects become :class:`CodeRecord` and anything that
    cannot be materialised becomes :class:`UnknownConstant`.  A section
    that fails part-way keeps the constants decoded so far and names the
    failure in ``errors`` instead of raising.
    """
    if endian not in ("little", "big"):
        endian = "little"
    parsed = _parse_blob_at(blob, 0, endian, strict=False)
    if parsed is not None:
        sections, end = parsed
        if end < len(blob) and sections:
            sections[-1]["errors"].append(
                "trailing_bytes: %d unparsed bytes after last section"
                % (len(blob) - end)
            )
        return sections
    # Direct-blob variant: a bare payload (uint16 count + values + '.').
    count, constants, errors, exact = _parse_section_payload(
        blob, 0, len(blob), endian
    )
    if exact:
        return [
            {
                "name": "",
                "offset": 0,
                "size": len(blob),
                "total_size": len(blob),
                "data_offset": 0,
                "count": count,
                "constants": constants,
                "errors": [],
            }
        ]
    return []


def _endian_from_fmt(fmt: dict | None) -> str:
    if isinstance(fmt, dict):
        value = fmt.get("endian") or fmt.get("endianness")
        if isinstance(value, str) and value.lower().startswith("big"):
            return "big"
    return "little"


def _fmt_offset_hints(fmt: dict | None) -> list[int]:
    """Collect plausible blob offsets from a format-detection dict."""
    hints: list[int] = []
    if not isinstance(fmt, dict):
        return hints

    def add(value) -> None:
        if isinstance(value, int) and value >= 0 and value not in hints:
            hints.append(value)

    for key in (
        "constants_blob_offset",
        "constant_bin_offset",
        "blob_offset",
        "constants_offset",
    ):
        add(fmt.get(key))
    symbols = fmt.get("symbols")
    if isinstance(symbols, dict):
        for name, value in symbols.items():
            if "constant" in str(name):
                add(value if isinstance(value, int) else (value or {}).get("offset"))
    elif isinstance(symbols, list):
        for entry in symbols:
            if isinstance(entry, dict) and "constant" in str(entry.get("name", "")):
                add(entry.get("offset", entry.get("file_offset")))
    sections = fmt.get("sections")
    if isinstance(sections, list):
        for entry in sections:
            if isinstance(entry, dict) and "constant" in str(entry.get("name", "")):
                add(entry.get("offset", entry.get("file_offset")))
    return hints


def _candidate_score(sections: list[dict]) -> tuple:
    names = [s["name"] for s in sections]
    return (
        1 if ".bytecode" in names else 0,
        1 if "" in names else 0,
        len(sections),
        sum(s["count"] for s in sections),
    )


def find_constants_blob(
    data: bytes, fmt: dict | None = None
) -> tuple[int, bytes, str] | None:
    """Find the constants blob inside ``data``.

    Returns ``(offset, blob_bytes, method)`` or ``None``.  A candidate is
    only accepted if a full section chain decodes exactly (right number of
    values, end marker at each payload end), which makes false positives
    from look-alike strings in code practically impossible.  ``fmt`` is an
    optional format-detection dict; ``endian`` and any constant-blob
    offset/symbol hints in it are honoured first.
    """
    endian = _endian_from_fmt(fmt)
    candidates: list[tuple[tuple, int, int, str]] = []

    def consider(offset: int, method: str, require_chain: bool = False) -> None:
        if offset < 0 or offset >= len(data):
            return
        parsed = _parse_blob_at(data, offset, endian, strict=True)
        if parsed is None:
            return
        sections, end = parsed
        if require_chain and len(sections) < 2 and sections[0]["name"] not in (
            ".bytecode",
            "",
            ".files",
        ):
            return
        candidates.append((_candidate_score(sections), offset, end, method))

    for hint in _fmt_offset_hints(fmt):
        consider(hint, "fmt_hint")
    if candidates:
        _, offset, end, method = max(candidates)
        return offset, data[offset:end], method

    # Normal layout: the blob starts with the .bytecode section.  The same
    # string also occurs as a code reference, so validate every hit.
    start = 0
    attempts = 0
    while attempts < MAX_SCAN_CANDIDATES:
        hit = data.find(_BYTECODE_MARKER, start)
        if hit < 0:
            break
        attempts += 1
        consider(hit, "bytecode_marker")
        start = hit + 1
    if candidates:
        _, offset, end, method = max(candidates)
        return offset, data[offset:end], method

    # Fallback: any plausible section name starting a valid chain.
    attempts = 0
    for match in _SECTION_NAME_RE.finditer(data):
        if attempts >= MAX_SCAN_CANDIDATES:
            break
        # Section names in the blob follow the previous payload (usually
        # '.'), never another name character.
        if match.start() > 0 and (
            chr(data[match.start() - 1]).isalnum() or data[match.start() - 1] == 0x5F
        ):
            continue
        attempts += 1
        consider(match.start(), "section_scan", require_chain=True)
        if candidates and max(candidates)[0][2] >= 2:
            break
    if candidates:
        _, offset, end, method = max(candidates)
        return offset, data[offset:end], method
    return None


def locate_and_parse(data: bytes, fmt: dict | None = None) -> dict:
    """Find and decode the constants blob in ``data``.

    Returns ``{"found", "offset", "method", "sections", "errors"}`` where
    section offsets are relative to the blob start; add ``offset`` for
    absolute file offsets.
    """
    endian = _endian_from_fmt(fmt)
    found = find_constants_blob(data, fmt)
    if found is None:
        return {
            "found": False,
            "offset": None,
            "method": None,
            "sections": [],
            "errors": ["constants_blob_not_found"],
        }
    offset, blob, method = found
    sections = parse_constants_blob(blob, endian=endian)
    errors: list[str] = []
    for section in sections:
        for error in section["errors"]:
            errors.append("section %r: %s" % (section["name"], error))
    return {
        "found": True,
        "offset": offset,
        "method": method,
        "sections": sections,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Complete string inventory
#
# Denominator definition (strings): every ``str`` / ``bytes`` value reachable
# from the decoded constants blob, counted two ways:
#
# * occurrences -- each place a value appears: a top-level constant, nested
#   inside a dict (key or value), list/tuple/set/frozenset, slice/range
#   bound, generic-alias/union argument, a fallback record's items, or a
#   code record's name / qualname / argument names / free-variable names.
#   Docstrings are ordinary string constants in the blob (there is no
#   docstring tag), so they are included as values; the inventory does not
#   guess which strings are docstrings.
# * unique values -- the distinct ``str`` values (and, separately, the
#   distinct ``bytes`` values) among those occurrences.
#
# Nothing reachable is skipped: in particular a dict is inventoried by its
# keys and values whatever its keys are called.  ``UnknownConstant`` raw
# payloads are reported as bytes occurrences with role ``unknown_raw`` so an
# undecodable constant is named in the inventory instead of vanishing.
# ---------------------------------------------------------------------------

_MAX_INVENTORY_OCCURRENCES = 2_000_000


def _inventory_walk(value, module, index, path, role, out, seen_ids):
    if len(out) >= _MAX_INVENTORY_OCCURRENCES:
        return
    if isinstance(value, str):
        out.append({"module": module, "constant_index": index,
                    "path": path, "role": role, "kind": "str",
                    "value": value})
        return
    if isinstance(value, (bytes, bytearray)):
        out.append({"module": module, "constant_index": index,
                    "path": path, "role": role, "kind": "bytes",
                    "value": bytes(value)})
        return
    if isinstance(value, CodeRecord):
        for field_name, role_name in (("name", "code_name"),
                                      ("qualname", "code_qualname")):
            text = getattr(value, field_name, "")
            if isinstance(text, str) and text:
                out.append({"module": module, "constant_index": index,
                            "path": "%s.%s" % (path, field_name),
                            "role": role_name, "kind": "str",
                            "value": text})
        for field_name, role_name in (("arg_names", "arg_name"),
                                      ("free_vars", "free_var")):
            for pos, text in enumerate(getattr(value, field_name, ()) or ()):
                if isinstance(text, str):
                    out.append({"module": module, "constant_index": index,
                                "path": "%s.%s[%d]" % (path, field_name, pos),
                                "role": role_name, "kind": "str",
                                "value": text})
        return
    if isinstance(value, UnknownConstant):
        if value.raw:
            out.append({"module": module, "constant_index": index,
                        "path": path, "role": "unknown_raw", "kind": "bytes",
                        "value": bytes(value.raw)})
        return
    # Containers: guard against self-referential structures (a decoded blob
    # cannot contain cycles, but hand-built inputs in tests/callers could).
    marker = id(value)
    if marker in seen_ids:
        return
    if isinstance(value, dict):
        seen_ids.add(marker)
        for pos, (key, item) in enumerate(value.items()):
            _inventory_walk(key, module, index,
                            "%s.key[%d]" % (path, pos), "dict_key",
                            out, seen_ids)
            _inventory_walk(item, module, index,
                            "%s.value[%d]" % (path, pos), "dict_value",
                            out, seen_ids)
        seen_ids.discard(marker)
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        seen_ids.add(marker)
        items = list(value)
        if isinstance(value, (set, frozenset)):
            items.sort(key=repr)
        for pos, item in enumerate(items):
            _inventory_walk(item, module, index,
                            "%s[%d]" % (path, pos), "container_item",
                            out, seen_ids)
        seen_ids.discard(marker)
        return
    if isinstance(value, (DictRecord, SetRecord)):
        seen_ids.add(marker)
        for pos, item in enumerate(value.items or []):
            if isinstance(item, tuple) and len(item) == 2:
                _inventory_walk(item[0], module, index,
                                "%s.key[%d]" % (path, pos), "dict_key",
                                out, seen_ids)
                _inventory_walk(item[1], module, index,
                                "%s.value[%d]" % (path, pos), "dict_value",
                                out, seen_ids)
            else:
                _inventory_walk(item, module, index,
                                "%s[%d]" % (path, pos), "container_item",
                                out, seen_ids)
        seen_ids.discard(marker)
        return
    if isinstance(value, GenericAliasRecord):
        _inventory_walk(value.origin, module, index,
                        path + ".origin", "container_item", out, seen_ids)
        _inventory_walk(value.args, module, index,
                        path + ".args", "container_item", out, seen_ids)
        return
    if isinstance(value, UnionRecord):
        _inventory_walk(value.args, module, index,
                        path + ".args", "container_item", out, seen_ids)
        return
    if isinstance(value, slice):
        for field_name in ("start", "stop", "step"):
            _inventory_walk(getattr(value, field_name), module, index,
                            "%s.%s" % (path, field_name), "container_item",
                            out, seen_ids)
        return
    # Numbers, booleans, None, builtin types and other scalars carry no
    # string content.


def iter_constant_strings(sections) -> list[dict]:
    """Every str/bytes occurrence in decoded blob ``sections``.

    ``sections`` is the list returned by :func:`parse_constants_blob` /
    :func:`locate_and_parse`.  Each occurrence is ``{"module",
    "constant_index", "path", "role", "kind", "value"}`` where ``role`` is
    one of ``value``, ``dict_key``, ``dict_value``, ``container_item``,
    ``code_name``, ``code_qualname``, ``arg_name``, ``free_var`` or
    ``unknown_raw`` and ``kind`` is ``"str"`` or ``"bytes"``.  This is the
    complete denominator for blob strings: if a string was decoded from
    the blob, it appears here, whatever container or key name it sat under.
    """
    out: list[dict] = []
    if not isinstance(sections, (list, tuple)):
        return out
    for section in sections:
        if not isinstance(section, dict):
            continue
        module = section.get("name", "")
        constants = section.get("constants") or []
        for index, value in enumerate(constants):
            _inventory_walk(value, module, index, "constants[%d]" % index,
                            "value", out, set())
            if len(out) >= _MAX_INVENTORY_OCCURRENCES:
                return out
    return out
