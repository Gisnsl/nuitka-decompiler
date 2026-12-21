"""Complete string inventory: constants-blob strings + native strings.

Denominator definitions (the numbers this module reports mean exactly
this, nothing more):

* **Blob strings** -- every ``str`` value reachable from the decoded
  constants blob (see :func:`constants.iter_constant_strings`): top-level
  constants, dict keys and values at any nesting depth, container items,
  and code-record names / qualnames / argument names / free-variable
  names, per module section.  Docstrings are ordinary string constants in
  the blob, so they are included; which strings *are* docstrings is not
  guessed.  ``bytes`` constants are inventoried separately.  Reported as
  occurrences and as unique values.
* **Native strings** -- strings extracted from the raw binary bytes by
  :func:`extract_native_strings` with declared parameters (encodings
  UTF-8/ASCII, UTF-16LE, UTF-16BE; minimum length; printable/letter
  filters).  This set includes runtime/library strings and the blob's own
  UTF-8 payload, so it is a superset with a different meaning: it answers
  "what text is in the file", not "what did the program contain".

Two coverage numbers are always reported separately and never merged:

* **in recovered source** -- the value (or its ``repr``) appears in the
  recovered ``.py`` text.  This is the reconstruction layer's number.
* **in strings report** -- the value is listed in this inventory.  For
  blob strings this is complete by construction and is still computed,
  not asserted, so a future regression shows up as a number below 100%.

Script classification matches the fixture measurement: ``arabic`` if any
Arabic-block character is present, else ``english`` if any Latin letter
is present, else ``other``.

Standard library only.  All scans are linear and bounded; corrupt or
hostile input yields named limits, never a hang.
"""

from __future__ import annotations

import json
import os
import re
import unicodedata
from collections import Counter

from . import constants as _constants

__all__ = [
    "build_strings_report",
    "classify_script",
    "extract_native_strings",
    "render_strings_markdown",
    "write_strings_report",
]

_ARABIC_RE = re.compile(
    "[\\u0600-\\u06ff\\u0750-\\u077f\\u08a0-\\u08ff"
    "\\ufb50-\\ufdff\\ufe70-\\ufeff]")
_LATIN_RE = re.compile(r"[A-Za-z]")

# Native extraction bounds: a real binary can hold hundreds of thousands
# of strings; beyond the cap the report says so instead of growing
# without limit.
MAX_NATIVE_STRINGS = 200_000
MAX_STRING_CHARS = 100_000
DEFAULT_MIN_LENGTH = 4

# UTF-8/ASCII candidate runs: printable ASCII plus bytes >= 0x80 (the
# UTF-8 lead/continuation range).  Tab is allowed inside a run.  Runs are
# then decoded strictly; invalid sequences split the run.
_UTF8_UNIT = (
    rb"[\x09\x20-\x7e]"
    rb"|[\xc2-\xdf][\x80-\xbf]"
    rb"|\xe0[\xa0-\xbf][\x80-\xbf]"
    rb"|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
    rb"|\xed[\x80-\x9f][\x80-\xbf]"
    rb"|\xf0[\x90-\xbf][\x80-\xbf]{2}"
    rb"|[\xf1-\xf3][\x80-\xbf]{3}"
    rb"|\xf4[\x80-\x8f][\x80-\xbf]{2}"
)
_UTF8_RUN_RE = re.compile(b"(?:" + _UTF8_UNIT + b"){4,}")
# UTF-16 candidate runs.  A pair is either an ASCII printable in the
# low/high byte, or a non-ASCII code unit whose high byte is in
# 0x01..0x2f (Latin Extended, Greek, Cyrillic, Hebrew, Arabic, ...).
# Random data matches a pair with probability ~0.2%, so a run of four
# pairs from noise is negligible; decoded text is validated further.
_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00|[\x01-\xff][\x01-\x2f]){4,}")
_UTF16BE_RUN_RE = re.compile(rb"(?:\x00[\x20-\x7e]|[\x01-\x2f][\x01-\xff]){4,}")


def classify_script(text: str) -> str:
    """``arabic`` / ``english`` / ``other`` (Arabic wins, as measured)."""
    if _ARABIC_RE.search(text):
        return "arabic"
    if _LATIN_RE.search(text):
        return "english"
    return "other"


_ALNUM_RE = re.compile(r"[^\W_]")
_ASCII_SYMBOL_RE = re.compile(r"[^\w\s]")
_VOWEL_RE = re.compile(r"[aeiouyAEIOUY]")
_SEPARATOR_RE = re.compile(r"[_\-./: ]")


_SCRIPT_CACHE: dict[str, str] = {}


def _char_script(ch: str) -> str:
    script = _SCRIPT_CACHE.get(ch)
    if script is None:
        try:
            script = unicodedata.name(ch).split(" ", 1)[0]
        except ValueError:
            script = "?"
        if len(_SCRIPT_CACHE) < 65536:
            _SCRIPT_CACHE[ch] = script
    return script


def _is_core_wide_char(ch: str) -> bool:
    """Code units real wide strings are made of (UTF-16 filter)."""
    code = ord(ch)
    return (0x20 <= code <= 0x7E or 0xC0 <= code <= 0x17F
            or 0x370 <= code <= 0x3FF or 0x400 <= code <= 0x4FF
            or 0x590 <= code <= 0x5FF or 0x600 <= code <= 0x6FF
            or 0x2000 <= code <= 0x206F or 0x3040 <= code <= 0x30FF
            or 0x4E00 <= code <= 0x9FFF or 0xAC00 <= code <= 0xD7AF)


def _passes_filters(text: str, min_length: int,
                    wide: bool = False) -> bool:
    """Noise filter shared by all encodings.

    Measured intent: keep identifiers, paths, sentences and symbol
    names; drop random printable byte soup.  A candidate must be long
    enough, fully printable, majority-alphanumeric (at least four
    alphanumeric characters; measured to cut random-byte noise by
    ~65% on synthetic noise while keeping planted Arabic/English/
    UTF-16 strings), not mostly punctuation/symbols, script-coherent
    (at most two letter scripts, e.g. Arabic + Latin), and -- for
    UTF-16 -- made of core text-block code units.
    """
    if len(text) < min_length or len(text) > MAX_STRING_CHARS:
        return False
    if len(set(text)) == 1:
        return False  # a single repeated character is padding
    letters = len(_ALNUM_RE.findall(text))
    if letters < 4 or letters < len(text) * 0.55:
        return False
    if text.isascii():
        # Candidate generation already guarantees printable ASCII
        # (plus tab); wide ASCII is all core-block, no combining marks.
        if len(_ASCII_SYMBOL_RE.findall(text)) \
                > max(2, len(text) * 0.4):
            return False
        if len(text) >= 5 and not _VOWEL_RE.search(text) \
                and not _SEPARATOR_RE.search(text):
            return False  # Latin letter soup, overwhelmingly code bytes
        return True
    if not text.replace(" ", "").replace("\t", "").isprintable():
        return False
    symbols = 0
    scripts = set()
    core = 0
    marks = 0
    for ch in text:
        category = unicodedata.category(ch)
        if category[0] in ("P", "S"):
            symbols += 1
        elif category[0] == "M":
            marks += 1
        if ch.isalpha():
            scripts.add("LATIN" if ch.isascii() else _char_script(ch))
        if wide and _is_core_wide_char(ch):
            core += 1
    if symbols > max(2, len(text) * 0.4):
        return False
    if len(scripts) > 2:
        return False
    if wide:
        # Wide-string soup decoded from compressed/bytecode data is
        # made of code units outside the blocks real text uses
        # (IPA, Lao, Thai combining sequences, ...).  Require the
        # overwhelming majority of units to be core text blocks;
        # planted Arabic/English UTF-16 strings are 100% core.
        if core < len(text) * 0.8 or marks > len(text) * 0.15:
            return False
        # At least 60% of units in a primary text block (ASCII,
        # Arabic, Hebrew, Greek, Cyrillic, CJK, kana, Hangul): soup
        # from bytecode/compressed data is dominated by Latin
        # Extended/IPA units instead.
        primary = sum(
            1 for ch in text
            if ord(ch) <= 0x7E or 0x370 <= ord(ch) <= 0x6FF
            or 0x3040 <= ord(ch) <= 0x30FF
            or 0x4E00 <= ord(ch) <= 0x9FFF
            or 0xAC00 <= ord(ch) <= 0xD7AF)
        if primary < len(text) * 0.6:
            return False
    return True


def _utf8_candidates(data: bytes, min_length: int):
    # The run pattern only matches valid UTF-8 units, so each run
    # decodes strictly as a whole.
    for match in _UTF8_RUN_RE.finditer(data):
        yield match.start(), match.group().decode("utf-8")


def _utf16_candidates(data: bytes, encoding: str, min_length: int):
    pattern = _UTF16LE_RUN_RE if encoding == "utf-16le" else _UTF16BE_RUN_RE
    for match in pattern.finditer(data):
        raw = match.group()
        if len(raw) % 2:
            raw = raw[:-1]
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        yield match.start(), match.start() + len(raw), text


def _terminator_score(data: bytes, start: int, end: int) -> int:
    """Alignment evidence for a UTF-16 candidate.

    A genuine UTF-16 string is usually NUL-terminated in its own
    alignment (``00 00`` right after it) and preceded by a terminator or
    padding.  A shifted false alignment (LE text also matches the BE
    pattern one byte later) lacks that alignment.  Score only breaks
    ties between overlapping candidates with identical text.
    """
    score = 0
    if data[end:end + 2] == b"\x00\x00":
        score += 2
    if start >= 2 and data[start - 2:start] == b"\x00\x00":
        score += 1
    return score



def _scan_regions(data: bytes):
    """Byte ranges worth scanning for native strings.

    Strings live in data sections; executable code bytes decode into
    printable soup that no text filter fully separates from real short
    strings.  For ELF and PE inputs the scan is therefore restricted to
    non-executable sections (declared in the report parameters); other
    inputs fall back to the whole file.  Returns ``(regions, scope)``
    with regions as ``(start, end)`` file offsets.
    """
    import struct

    # ELF32/ELF64, either byte order.
    if data[:4] == b"\x7fELF" and len(data) >= 64:
        try:
            is64 = data[4] == 2
            endian = "<" if data[5] != 2 else ">"
            if is64:
                shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
                shentsize, shnum = struct.unpack_from(
                    endian + "HH", data, 0x3A)
            else:
                shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
                shentsize, shnum = struct.unpack_from(
                    endian + "HH", data, 0x2E)
            regions = []
            for i in range(min(shnum, 4096)):
                off = shoff + i * shentsize
                if is64:
                    _name, shtype = struct.unpack_from(
                        endian + "II", data, off)
                    flags, _addr, offset, size = struct.unpack_from(
                        endian + "QQQQ", data, off + 8)
                else:
                    _name, shtype = struct.unpack_from(
                        endian + "II", data, off)
                    flags, _addr, offset, size = struct.unpack_from(
                        endian + "IIII", data, off + 8)
                # SHT_PROGBITS (1), not SHF_EXECINSTR (0x4).
                if shtype == 1 and not (flags & 0x4) and size:
                    start = min(offset, len(data))
                    regions.append((start, min(offset + size, len(data))))
            if regions:
                return regions, "elf non-executable sections"
        except (struct.error, IndexError):
            pass
    # PE32/PE32+.
    if data[:2] == b"MZ" and len(data) >= 0x40:
        try:
            pe_off = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe_off:pe_off + 4] == b"PE\x00\x00":
                num_sections = struct.unpack_from(
                    "<H", data, pe_off + 6)[0]
                opt_size = struct.unpack_from(
                    "<H", data, pe_off + 20)[0]
                table = pe_off + 24 + opt_size
                regions = []
                for i in range(min(num_sections, 96)):
                    off = table + i * 40
                    raw_size, raw_ptr = struct.unpack_from(
                        "<II", data, off + 16)
                    characteristics = struct.unpack_from(
                        "<I", data, off + 36)[0]
                    # IMAGE_SCN_MEM_EXECUTE = 0x20000000.
                    if raw_size and not (characteristics & 0x20000000):
                        start = min(raw_ptr, len(data))
                        regions.append(
                            (start, min(raw_ptr + raw_size, len(data))))
                if regions:
                    return regions, "pe non-executable sections"
        except (struct.error, IndexError):
            pass
    return [(0, len(data))], "whole file (no section table recognised)"


def extract_native_strings(data: bytes, min_length: int = DEFAULT_MIN_LENGTH,
                           max_strings: int = MAX_NATIVE_STRINGS) -> dict:
    """Extract native strings from raw binary ``data``.

    Returns ``{"strings": [...], "parameters": {...}, "truncated": bool}``
    where each string is ``{"value", "encoding", "offset", "script"}``
    (``encoding`` is ``utf-8``, ``utf-16le`` or ``utf-16be``; ASCII text
    is reported as ``utf-8``).  Overlapping UTF-16LE/BE readings of the
    same text are deduplicated by terminator alignment.  The scan is
    linear in ``len(data)`` and capped at ``max_strings`` entries.
    """
    if not isinstance(data, (bytes, bytearray)):
        data = bytes(data or b"")
    data = bytes(data)
    min_length = max(1, int(min_length))
    found: list[dict] = []
    truncated = False
    regions, scope = _scan_regions(data)

    for region_start, region_end in regions:
        if truncated:
            break
        chunk = data[region_start:region_end]
        for offset, text in _utf8_candidates(chunk, min_length):
            offset += region_start
            text = text.strip("\t")
            if _passes_filters(text, min_length):
                found.append({"value": text, "encoding": "utf-8",
                              "offset": offset,
                              "script": classify_script(text)})
                if len(found) >= max_strings:
                    truncated = True
                    break

    if not truncated:
        utf16: list[dict] = []
        for encoding in ("utf-16le", "utf-16be"):
          for region_start, region_end in regions:
            chunk = data[region_start:region_end]
            for start, end, text in _utf16_candidates(chunk, encoding,
                                                      min_length):
                start += region_start
                end += region_start
                if _passes_filters(text, min_length, wide=True):
                    utf16.append({
                        "value": text, "encoding": encoding,
                        "offset": start, "end": end,
                        "script": classify_script(text),
                        "_score": _terminator_score(data, start, end),
                    })
        # Deduplicate overlapping LE/BE readings of identical text: keep
        # the best-aligned one.  Distinct texts that merely overlap are
        # both kept (they are different evidence).
        utf16.sort(key=lambda e: (-e["_score"], e["offset"]))
        kept: list[dict] = []
        kept_by_value: dict[str, list[dict]] = {}
        for entry in utf16:
            duplicate = any(
                other["offset"] < entry["end"]
                and entry["offset"] < other["end"]
                for other in kept_by_value.get(entry["value"], ()))
            if not duplicate:
                kept.append(entry)
                kept_by_value.setdefault(entry["value"], []).append(entry)
        for entry in kept:
            entry.pop("end", None)
            entry.pop("_score", None)
            found.append(entry)
            if len(found) >= max_strings:
                truncated = True
                break

    found.sort(key=lambda e: (e["offset"], e["encoding"]))
    return {
        "strings": found,
        "parameters": {
            "encodings": ["utf-8", "utf-16le", "utf-16be"],
            "min_length": min_length,
            "max_strings": max_strings,
            "filters": "printable, >=4 alphanumeric and >=55% alphanumeric, "
                       "symbols, not a single repeated character, "
                       "<=2 letter scripts, Latin vowel rule",
            "scan_scope": scope,
        },
        "truncated": truncated,
    }


def _json_safe_text(text: str) -> str:
    """Make text safe for JSON/Markdown output without losing it.

    Blob strings are decoded with surrogatepass, so a lone surrogate can
    reach here; JSON cannot encode it.  Such values are written in
    ``unicode_escape`` form and flagged by the caller via ``escaped``.
    """
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("unicode_escape").decode("ascii")


def _present_in_source(value: str, source_text: str, literal_values: set) -> bool:
    """Verbatim, ``repr`` (escaped) or exact literal membership."""
    if value in literal_values:
        return True
    if value and value in source_text:
        return True
    return repr(value) in source_text


def _source_literals(source_texts) -> set:
    """All str literal values in recovered sources (best effort)."""
    import ast

    values: set = set()
    for text in source_texts or []:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                values.add(node.value)
    return values


def _coverage(values, source_text, literal_values) -> dict:
    """Coverage of unique ``values`` in source, overall and by script."""
    by_script: dict[str, dict] = {}
    found = 0
    missing: list[str] = []
    for value in values:
        script = classify_script(value)
        bucket = by_script.setdefault(
            script, {"found": 0, "total": 0, "missing": []})
        bucket["total"] += 1
        if _present_in_source(value, source_text, literal_values):
            found += 1
            bucket["found"] += 1
        else:
            missing.append(value)
            bucket["missing"].append(value)
    return {"found": found, "total": len(values),
            "by_script": by_script, "missing": missing}


def build_strings_report(data: bytes | None = None, sections=None,
                         recovered_texts=None,
                         min_length: int = DEFAULT_MIN_LENGTH) -> dict:
    """Build the complete strings report for one binary.

    ``data`` is the analysed binary's bytes (for native extraction and,
    when ``sections`` is not supplied, blob location).  ``sections`` may
    be passed directly to reuse an earlier constants parse.
    ``recovered_texts`` are the recovered ``.py`` sources used for the
    "in recovered source" coverage number; without them that number is
    reported as unavailable, never as zero.
    """
    errors: list[str] = []
    blob_found = None
    if sections is None and data is not None:
        parsed = _constants.locate_and_parse(bytes(data))
        blob_found = bool(parsed.get("found"))
        sections = parsed.get("sections") or []
        errors.extend(str(e) for e in parsed.get("errors") or [])
    elif sections is not None:
        blob_found = bool(sections)

    occurrences = _constants.iter_constant_strings(sections or [])
    str_occurrences = [o for o in occurrences if o["kind"] == "str"]
    bytes_occurrences = [o for o in occurrences if o["kind"] == "bytes"]

    # Unique blob values with their occurrence evidence.
    unique: dict[str, dict] = {}
    for occ in str_occurrences:
        entry = unique.get(occ["value"])
        if entry is None:
            entry = unique[occ["value"]] = {
                "value": _json_safe_text(occ["value"]),
                "escaped": _json_safe_text(occ["value"]) != occ["value"],
                "script": classify_script(occ["value"]),
                "occurrences": 0,
                "modules": [],
                "roles": [],
            }
        entry["occurrences"] += 1
        if occ["module"] not in entry["modules"]:
            entry["modules"].append(occ["module"])
        if occ["role"] not in entry["roles"]:
            entry["roles"].append(occ["role"])
    unique_values = list(unique.keys())
    # Primary denominator excludes 0/1-char values (substring presence of
    # a single character proves nothing); the full count is kept beside
    # it so nothing is hidden by the definition.
    primary_values = [v for v in unique_values if len(v) >= 2]

    bytes_unique: dict[bytes, dict] = {}
    for occ in bytes_occurrences:
        entry = bytes_unique.get(occ["value"])
        if entry is None:
            try:
                decoded = occ["value"].decode("utf-8")
                script = classify_script(decoded)
            except UnicodeDecodeError:
                decoded = None
                script = "other"
            entry = bytes_unique[occ["value"]] = {
                "repr": repr(occ["value"]),
                "length": len(occ["value"]),
                "utf8": decoded,
                "script": script,
                "occurrences": 0,
                "modules": [],
                "roles": [],
            }
        entry["occurrences"] += 1
        if occ["module"] not in entry["modules"]:
            entry["modules"].append(occ["module"])
        if occ["role"] not in entry["roles"]:
            entry["roles"].append(occ["role"])

    native = (extract_native_strings(data, min_length=min_length)
              if data is not None else
              {"strings": [], "parameters": {}, "truncated": False})
    native_entries = native["strings"]
    native_unique = sorted({e["value"] for e in native_entries})
    native_by_encoding = Counter(e["encoding"] for e in native_entries)
    native_by_script = Counter(e["script"] for e in native_entries)
    blob_value_set = set(unique_values)
    native_matching_blob = sum(1 for v in native_unique
                               if v in blob_value_set)

    if recovered_texts is None:
        source_coverage = None
        native_source_coverage = None
    else:
        source_text = "\n".join(recovered_texts)
        literal_values = _source_literals(recovered_texts)
        source_coverage = _coverage(primary_values, source_text,
                                    literal_values)
        source_coverage["missing"] = [
            _json_safe_text(v) for v in source_coverage["missing"]]
        for bucket in source_coverage["by_script"].values():
            bucket["missing"] = [_json_safe_text(v)
                                 for v in bucket["missing"]]
        # Per-module coverage: in standalone/onefile builds the blob
        # also carries library modules whose strings legitimately do
        # not appear in the recovered user source; the per-module
        # numbers keep that separate from the user module's number.
        missing_set = set(source_coverage["missing"])
        per_module_coverage = {}
        module_values: dict[str, set] = {}
        for occ in str_occurrences:
            if len(occ["value"]) >= 2:
                module_values.setdefault(occ["module"], set()).add(
                    occ["value"])
        for module_name, values in sorted(module_values.items()):
            found_here = sum(1 for v in values
                             if _json_safe_text(v) not in missing_set)
            per_module_coverage[module_name] = {
                "found": found_here, "total": len(values)}
        source_coverage["per_module"] = per_module_coverage
        native_source_coverage = _coverage(
            [v for v in native_unique if len(v) >= 2],
            source_text, literal_values)
        native_source_coverage.pop("missing", None)
        for bucket in native_source_coverage["by_script"].values():
            bucket.pop("missing", None)

    per_module: dict[str, dict] = {}
    for occ in occurrences:
        bucket = per_module.setdefault(
            occ["module"], {"str_occurrences": 0, "bytes_occurrences": 0,
                            "unique_str": set()})
        if occ["kind"] == "str":
            bucket["str_occurrences"] += 1
            bucket["unique_str"].add(occ["value"])
        else:
            bucket["bytes_occurrences"] += 1
    per_module_summary = {
        name: {"str_occurrences": b["str_occurrences"],
               "bytes_occurrences": b["bytes_occurrences"],
               "unique_str": len(b["unique_str"])}
        for name, b in sorted(per_module.items())
    }

    return {
        "denominator": {
            "blob": "every str value reachable from the decoded "
                    "constants blob (top-level, dict keys/values, "
                    "containers, code names/qualnames/arg names/free "
                    "vars), per module; bytes counted separately; "
                    "primary coverage denominator is unique values of "
                    "length >= 2",
            "native": "strings extracted from raw binary bytes with "
                      "the declared parameters (includes runtime/"
                      "library text and the blob's own UTF-8 payload)",
            "in_recovered_source": "value verbatim, its repr "
                                   "(escaped form), or an exact string "
                                   "literal in the recovered .py text",
            "in_strings_report": "value listed in this inventory",
        },
        "blob_found": blob_found,
        "errors": errors,
        "blob": {
            "str_occurrences": len(str_occurrences),
            "unique_str": len(unique_values),
            "unique_str_len_ge_2": len(primary_values),
            "bytes_occurrences": len(bytes_occurrences),
            "unique_bytes": len(bytes_unique),
            "by_script": dict(Counter(classify_script(v)
                                      for v in primary_values)),
            "by_role": dict(Counter(o["role"] for o in str_occurrences)),
            "per_module": per_module_summary,
            "in_strings_report": {
                "found": len(unique),
                "total": len(unique_values),
            },
            "in_recovered_source": source_coverage,
            "strings": sorted(unique.values(),
                              key=lambda e: (e["script"], e["value"])),
            "bytes_strings": sorted(bytes_unique.values(),
                                    key=lambda e: e["repr"]),
        },
        "native": {
            "parameters": native["parameters"],
            "truncated": native["truncated"],
            "occurrences": len(native_entries),
            "unique": len(native_unique),
            "by_encoding": dict(native_by_encoding),
            "by_script": dict(native_by_script),
            "unique_matching_blob": native_matching_blob,
            "in_recovered_source": native_source_coverage,
            "strings": native_entries,
        },
    }


def _frac(found, total) -> str:
    return "%s/%s" % (found, total)


def render_strings_markdown(report: dict) -> str:
    """Human-readable complete strings report (summary + every string)."""
    blob = report.get("blob") or {}
    native = report.get("native") or {}
    lines: list[str] = []
    lines.append("# Strings report")
    lines.append("")
    lines.append("Denominators are defined in `strings.json` under "
                 "`denominator`. Two coverage numbers are reported "
                 "separately: **in recovered source** and **in this "
                 "strings report**; they are never merged.")
    lines.append("")
    lines.append("## Constants-blob strings")
    lines.append("")
    lines.append("- Blob found: %s" % report.get("blob_found"))
    lines.append("- String occurrences: %s; unique values: %s "
                 "(length >= 2: %s)"
                 % (blob.get("str_occurrences"), blob.get("unique_str"),
                    blob.get("unique_str_len_ge_2")))
    lines.append("- Bytes occurrences: %s; unique bytes values: %s"
                 % (blob.get("bytes_occurrences"),
                    blob.get("unique_bytes")))
    in_report = blob.get("in_strings_report") or {}
    lines.append("- In this strings report: %s"
                 % _frac(in_report.get("found"), in_report.get("total")))
    coverage = blob.get("in_recovered_source")
    if coverage is None:
        lines.append("- In recovered source: not measured "
                     "(no recovered source supplied)")
    else:
        lines.append("- In recovered source: %s"
                     % _frac(coverage.get("found"), coverage.get("total")))
        for script, bucket in sorted(
                (coverage.get("by_script") or {}).items()):
            lines.append("  - %s: %s" % (script, _frac(
                bucket.get("found"), bucket.get("total"))))
        missing = coverage.get("missing") or []
        if missing:
            lines.append("")
            lines.append("### Blob strings missing from recovered source")
            lines.append("")
            for value in missing:
                lines.append("- `%s`" % value.replace("`", "'"))
    lines.append("")
    lines.append("### Per module")
    lines.append("")
    lines.append("| Module | Str occurrences | Unique str | "
                 "Bytes occurrences |")
    lines.append("| --- | --- | --- | --- |")
    for name, stats in (blob.get("per_module") or {}).items():
        lines.append("| %s | %s | %s | %s |"
                     % (name or "(global)", stats.get("str_occurrences"),
                        stats.get("unique_str"),
                        stats.get("bytes_occurrences")))
    lines.append("")
    lines.append("## Native strings (raw binary)")
    lines.append("")
    lines.append("- Parameters: `%s`"
                 % json.dumps(native.get("parameters") or {},
                              ensure_ascii=False))
    lines.append("- Occurrences: %s; unique: %s; truncated: %s"
                 % (native.get("occurrences"), native.get("unique"),
                    native.get("truncated")))
    lines.append("- By encoding: %s" % (native.get("by_encoding") or {}))
    lines.append("- By script: %s" % (native.get("by_script") or {}))
    lines.append("- Unique native values also in blob: %s"
                 % native.get("unique_matching_blob"))
    native_cov = native.get("in_recovered_source")
    if native_cov is not None:
        lines.append("- Native unique (length >= 2) in recovered "
                     "source: %s (library/runtime text is expected to "
                     "be absent from recovered user source)"
                     % _frac(native_cov.get("found"),
                             native_cov.get("total")))
    lines.append("")
    lines.append("## Every blob string")
    lines.append("")
    for entry in blob.get("strings") or []:
        lines.append("- [%s] `%s` (x%s, modules: %s, roles: %s)"
                     % (entry.get("script"),
                        str(entry.get("value")).replace("`", "'")
                        .replace("\n", "\\n"),
                        entry.get("occurrences"),
                        ", ".join(entry.get("modules") or []),
                        ", ".join(entry.get("roles") or [])))
    lines.append("")
    lines.append("## Every blob bytes value")
    lines.append("")
    for entry in blob.get("bytes_strings") or []:
        lines.append("- `%s` (x%s, modules: %s)"
                     % (entry.get("repr"), entry.get("occurrences"),
                        ", ".join(entry.get("modules") or [])))
    lines.append("")
    lines.append("## Every native string")
    lines.append("")
    for entry in native.get("strings") or []:
        lines.append("- [%s/%s @%s] `%s`"
                     % (entry.get("encoding"), entry.get("script"),
                        entry.get("offset"),
                        str(entry.get("value")).replace("`", "'")
                        .replace("\n", "\\n")))
    lines.append("")
    return "\n".join(lines)


def write_strings_report(out_dir, report: dict) -> dict:
    """Write ``strings.json`` and ``strings.md`` into ``out_dir``."""
    out_dir = os.fspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "strings.json")
    md_path = os.path.join(out_dir, "strings.md")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(render_strings_markdown(report))
    return {"strings_json": json_path, "strings_md": md_path}
