"""Extract embedded bytecode modules from a parsed ``.bytecode`` section.

In standalone/onefile builds, modules that were not compiled to C are
carried as marshalled code objects: each constant in the ``.bytecode``
section is a raw blob (tag ``X``) holding ``marshal.dumps(code)`` for one
module.  This module writes those blobs back out.  When the target Python
version is known and its ``.pyc`` magic is known, a proper 16-byte pyc
header (magic, flags=0, mtime=0, source size=0) is prepended and the file
is named ``.pyc``; otherwise the marshal data is written verbatim with a
``.bin`` name so nothing pretends to be a loadable pyc.

Module file names come from the code object's ``co_filename`` when the
marshal data can be read by this interpreter (same Python version);
otherwise entries are numbered ``bytecode_NNNN`` and the entry records
why.  Nothing extracted here is executed or imported.
"""

from __future__ import annotations

import importlib.util
import marshal
import sys
from pathlib import Path

__all__ = ["extract_bytecode"]

# CPython pyc magic numbers (first two bytes, little-endian) for versions
# whose values are firmly established.  The running interpreter's own
# magic is always taken from importlib, so same-version extraction works
# even for versions not listed here.
_PYC_MAGICS = {
    (3, 7): 3394,
    (3, 8): 3413,
    (3, 9): 3425,
    (3, 10): 3439,
    (3, 11): 3495,
    (3, 12): 3531,
    (3, 13): 3571,
    # 3627 verified against uv CPython 3.14.10
    # (importlib.util.MAGIC_NUMBER == 2b 0e 0d 0a), 2026-12-21.
    (3, 14): 3627,
}

MAX_ENTRIES = 100_000
MAX_ENTRY_SIZE = 512 * 1024 * 1024


def _normalise_version(python_version) -> tuple[int, int] | None:
    if python_version is None:
        return None
    if isinstance(python_version, (tuple, list)) and len(python_version) >= 2:
        try:
            return int(python_version[0]), int(python_version[1])
        except (TypeError, ValueError):
            return None
    if isinstance(python_version, str):
        parts = python_version.strip().split(".")
        if len(parts) >= 2:
            try:
                return int(parts[0]), int(parts[1])
            except ValueError:
                return None
        return None
    if isinstance(python_version, float):
        text = repr(python_version)
        return _normalise_version(text)
    return None


def _pyc_magic(version: tuple[int, int] | None) -> bytes | None:
    if version is None:
        return None
    if version == sys.version_info[:2]:
        return importlib.util.MAGIC_NUMBER
    number = _PYC_MAGICS.get(version)
    if number is None:
        return None
    return number.to_bytes(2, "little") + b"\r\n"


def _module_filename(blob: bytes) -> tuple[str | None, str | None]:
    """Best-effort co_filename from marshalled code; (name, error)."""
    try:
        code = marshal.loads(blob)
    except Exception as exc:
        return None, "marshal_unreadable_on_host: %s" % type(exc).__name__
    filename = getattr(code, "co_filename", None)
    if not isinstance(filename, str) or not filename:
        return None, "marshal_code_without_filename"
    return filename, None


def _safe_relative(filename: str) -> Path | None:
    normalised = filename.replace("\\", "/")
    if len(normalised) > 1 and normalised[1] == ":":
        normalised = normalised[2:]
    parts = [
        part
        for part in normalised.split("/")
        if part not in ("", ".", "..")
    ]
    if not parts:
        return None
    return Path(*parts)


def extract_bytecode(
    sections: list[dict] | None,
    out_dir,
    python_version: tuple | None = None,
) -> list[dict]:
    """Write ``.bytecode`` section entries to ``out_dir``.

    ``sections`` is the list produced by
    :func:`nuitka_decompiler.constants.parse_constants_blob`.
    ``python_version`` may be a ``(major, minor)`` tuple/list or a
    ``"3.12"`` string.  Returns one dict per entry:
    ``{"name", "path", "size", "marshal_size", "format", "errors"}``
    where ``format`` is ``"pyc"`` or ``"marshal-bin"`` and ``path`` is
    ``None`` for entries that could not be written.
    """
    results: list[dict] = []
    if not sections:
        return results
    section = None
    for candidate in sections:
        if isinstance(candidate, dict) and candidate.get("name") == ".bytecode":
            section = candidate
            break
    if section is None:
        return results
    version = _normalise_version(python_version)
    magic = _pyc_magic(version)
    extension = ".pyc" if magic is not None else ".bin"
    destination_root = Path(out_dir)
    destination_root.mkdir(parents=True, exist_ok=True)
    used: set[Path] = set()
    constants = section.get("constants") or []
    for index, value in enumerate(constants[:MAX_ENTRIES]):
        entry = {
            "name": None,
            "path": None,
            "size": 0,
            "marshal_size": 0,
            "format": "pyc" if magic is not None else "marshal-bin",
            "python_version": version,
            "errors": [],
        }
        results.append(entry)
        if not isinstance(value, (bytes, bytearray)):
            entry["errors"].append(
                "bytecode_entry_not_bytes: %s" % type(value).__name__
            )
            continue
        blob = bytes(value)
        entry["marshal_size"] = len(blob)
        if len(blob) > MAX_ENTRY_SIZE:
            entry["errors"].append(
                "bytecode_entry_too_large: %d bytes" % len(blob)
            )
            continue
        filename, error = _module_filename(blob)
        if error:
            entry["errors"].append(error)
        relative = _safe_relative(filename) if filename else None
        if relative is None:
            relative = Path("bytecode_%04d" % index)
        else:
            entry["name"] = filename
            if relative.suffix in (".py", ".pyc", ".pyo"):
                relative = relative.with_suffix("")
        target = destination_root / (str(relative) + extension)
        suffix = 2
        while target in used or target.exists():
            target = destination_root / ("%s_%d%s" % (relative, suffix, extension))
            suffix += 1
        used.add(target)
        payload = (magic + b"\x00" * 12 + blob) if magic is not None else blob
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
        except OSError as exc:
            entry["errors"].append("write_failed: %s" % exc)
            continue
        entry["path"] = str(target)
        entry["size"] = len(payload)
        if entry["name"] is None:
            entry["name"] = target.name
    if len(constants) > MAX_ENTRIES:
        results.append(
            {
                "name": None,
                "path": None,
                "size": 0,
                "marshal_size": 0,
                "format": "pyc" if magic is not None else "marshal-bin",
                "python_version": version,
                "errors": [
                    "bytecode_entry_limit: %d entries, only first %d written"
                    % (len(constants), MAX_ENTRIES)
                ],
            }
        )
    return results
