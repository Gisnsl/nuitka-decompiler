"""Locate, parse and statically unpack a Nuitka onefile payload.

Format facts established from the onefile bootstrap C source and the
onefile compressor tool shipped with Nuitka (verified identical in the
4.4.4 fixture toolchain and the 4.5rc5 sources); this is an independent
implementation and never executes anything from the payload::

    payload := header toc body [uint64 payload_size]
    header  := [b"KAYKAY!"] uint64 toc_size  uint64 body_size
    toc     := entry+                      (uncompressed)
    entry   := uint32 flags [uint32 crc32] uint64 size
               name "\\0" [link_target "\\0"]
    body    := file contents concatenated in toc order,
               optionally as a single zstd stream

The ``KAYKAY!`` magic is only written in debug builds.  The crc32 field is
present unless the payload was built in temporary mode (no checksums); both
entry sizes are tried and the one whose table of contents parses exactly
(last entry flagged ``LAST``, cursor landing on the toc end) wins.  Entry
flags: 1 = executable, 2 = symlink (followed by a link target string, size
0, no body bytes), 4 = last entry.  Names are UTF-8 on POSIX and UTF-16LE
on Windows, NUL-terminated in the respective character width.  Integers
use native byte order (little-endian in practice).

The payload is either attached after the executable image (overlay: the
trailing uint64 stores the payload size excluding itself, and on signed
PE files a certificate table may follow it) or embedded inside the image
as a blob.  :func:`parse_onefile` tries, in order: the overlay trailer
(at EOF / before a PE certificate table), the debug magic, a scan around
zstd frame starts, and a bounded aligned scan for a plausible header
whose toc validates exactly.

The much older pre-TOC onefile layout (``KA``-prefixed compressed stream)
is not supported; it is reported as not found rather than guessed at.
"""

from __future__ import annotations

import binascii
import os
import struct
from pathlib import Path

__all__ = ["parse_onefile", "unpack_onefile"]

_MAGIC = b"KAYKAY!"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_FLAG_EXECUTABLE = 1
_FLAG_SYMLINK = 2
_FLAG_LAST = 4
_KNOWN_FLAGS = _FLAG_EXECUTABLE | _FLAG_SYMLINK | _FLAG_LAST

MAX_TOC_SIZE = 256 * 1024 * 1024
MAX_FILES = 1_000_000
MAX_NAME_CHARS = 4096
MAX_TOTAL_UNPACKED = 8 * 1024**3
MAX_SCAN_BYTES = 1024**3
MAX_TOC_PARSE_ATTEMPTS = 5000


def _read_u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _read_u64(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 8], "little")


def _parse_toc(
    data: bytes, start: int, end: int, entry_size: int, encoding: str
) -> list[dict] | None:
    """Parse a toc exactly; return entries or None if it does not validate."""
    width = 2 if encoding == "utf-16le" else 1
    terminator = b"\x00\x00" if width == 2 else b"\x00"
    entries: list[dict] = []
    pos = start
    body_offset = 0
    while True:
        if len(entries) >= MAX_FILES or pos + entry_size > end:
            return None
        flags = _read_u32(data, pos)
        if flags & ~_KNOWN_FLAGS:
            return None
        if entry_size == 16:
            crc32 = _read_u32(data, pos + 4)
            size = _read_u64(data, pos + 8)
        else:
            crc32 = 0
            size = _read_u64(data, pos + 4)
        pos += entry_size

        def read_name(cursor: int) -> tuple[str, int] | None:
            # Find the terminator on a character boundary.
            limit = min(end, cursor + (MAX_NAME_CHARS + 1) * width)
            scan = cursor
            while scan + width <= limit:
                if data[scan : scan + width] == terminator:
                    raw = data[cursor:scan]
                    try:
                        text = raw.decode(encoding)
                    except UnicodeDecodeError:
                        return None
                    if not text or any(ord(ch) < 0x20 for ch in text):
                        return None
                    return text, scan + width
                scan += width
            return None

        named = read_name(pos)
        if named is None:
            return None
        name, pos = named
        link_target = None
        if flags & _FLAG_SYMLINK:
            linked = read_name(pos)
            if linked is None:
                return None
            link_target, pos = linked
            if size != 0:
                return None
        if size > MAX_TOTAL_UNPACKED:
            return None
        entries.append(
            {
                "name": name,
                "size": size,
                "offset": body_offset,
                "flags": flags,
                "crc32": crc32 or None,
                "executable": bool(flags & _FLAG_EXECUTABLE),
                "symlink": bool(flags & _FLAG_SYMLINK),
                "link_target": link_target,
            }
        )
        body_offset += size
        if body_offset > MAX_TOTAL_UNPACKED:
            return None
        if flags & _FLAG_LAST:
            break
    if pos != end or not entries:
        return None
    return entries


def _try_payload(data: bytes, offset: int, limit: int) -> dict | None:
    """Validate a payload starting at ``offset``; internal dict or None."""
    header_size = 16
    pos = offset
    if data[pos : pos + len(_MAGIC)] == _MAGIC:
        header_size += len(_MAGIC)
        pos += len(_MAGIC)
    if pos + 16 > limit:
        return None
    toc_size = _read_u64(data, pos)
    body_size = _read_u64(data, pos + 8)
    if toc_size == 0 or toc_size > MAX_TOC_SIZE:
        return None
    toc_start = offset + header_size
    body_start = toc_start + toc_size
    body_end = body_start + body_size
    if body_end > limit:
        return None
    for entry_size in (16, 12):
        for encoding in ("utf-8", "utf-16le"):
            entries = _parse_toc(data, toc_start, body_start, entry_size, encoding)
            if entries is None:
                continue
            total = sum(entry["size"] for entry in entries)
            # A real payload carries files with path-like names and a
            # non-empty body; a coincidental header inside native code
            # (seen on aarch64 .so) yields one control-char name and a
            # zero body, which must not claim onefile.
            if total == 0 or body_size == 0:
                continue
            if any(
                len(entry["name"]) < 2
                or not entry["name"].isprintable()
                or not any(ch.isalnum() for ch in entry["name"])
                for entry in entries
            ):
                continue
            body = data[body_start:body_end]
            if body_size > 0 and (
                body.startswith(_ZSTD_MAGIC)
                or (len(body) >= 4 and 0x50 <= body[0] <= 0x5F and body[1:4] == b"\x2a\x4d\x18")
            ):
                compression = "zstd"
            elif body_size == total:
                compression = None
            else:
                continue
            for entry in entries:
                entry["data_offset"] = (
                    body_start + entry["offset"] if compression is None else None
                )
            return {
                "found": True,
                "is_onefile": True,
                "payload_offset": offset,
                "payload_size": header_size + toc_size + body_size,
                "header_size": header_size,
                "toc_size": toc_size,
                "body_size": body_size,
                "body_offset": body_start,
                "compression": compression,
                "compressed": compression is not None,
                "entry_format": "crc32" if entry_size == 16 else "no_crc32",
                "name_encoding": encoding,
                "total_unpacked_size": total,
                "files": entries,
                "errors": [],
            }
    return None


def _pe_certificate_offset(data: bytes) -> int | None:
    """Offset of the PE certificate table (payload ends before it), if any."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe_offset = _read_u32(data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return None
    optional_magic = int.from_bytes(data[pe_offset + 24 : pe_offset + 26], "little")
    if optional_magic == 0x10B:  # PE32
        directory_offset = pe_offset + 24 + 96
    elif optional_magic == 0x20B:  # PE32+
        directory_offset = pe_offset + 24 + 112
    else:
        return None
    security_entry = directory_offset + 4 * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY
    if security_entry + 8 > len(data):
        return None
    cert_offset = _read_u32(data, security_entry)
    cert_size = _read_u32(data, security_entry + 4)
    if cert_size and 0 < cert_offset <= len(data):
        return cert_offset
    return None


def _overlay_candidates(data: bytes) -> list[tuple[int, int, str]]:
    """(payload_offset, limit, method) from the trailing size field."""
    candidates = []
    ends = [len(data)]
    cert_offset = _pe_certificate_offset(data)
    if cert_offset is not None and cert_offset != len(data):
        ends.insert(0, cert_offset)
    for end in ends:
        if end < 8:
            continue
        payload_size = _read_u64(data, end - 8)
        if 16 <= payload_size < end - 8:
            candidates.append((end - 8 - payload_size, end - 8, "overlay_trailer"))
    return candidates


def _scan_candidates(data: bytes):
    """Yield (offset, limit, method) candidates from bounded scans."""
    # Debug builds carry an explicit magic.
    start = 0
    for _ in range(64):
        hit = data.find(_MAGIC, start)
        if hit < 0:
            break
        yield hit, len(data), "debug_magic"
        start = hit + 1
    # Embedded compressed payload: the body is a zstd frame and the toc
    # ends exactly where the frame starts, so a header at h must store
    # toc_size == frame_start - h - header_size.  Payloads are normally
    # 8-byte aligned and the toc is small, so scan aligned offsets
    # backwards from each frame first, then every offset.
    frames = []
    start = 0
    for _ in range(64):
        frame = data.find(_ZSTD_MAGIC, start)
        if frame < 0:
            break
        frames.append(frame)
        start = frame + 1
    unpack_u64 = struct.Struct("<Q").unpack_from
    iterations = 0
    for step in (8, 1):
        for frame in frames:
            window_start = max(0, frame - 16 - MAX_TOC_SIZE)
            last = frame - 16
            last -= last % step
            for header in range(last, window_start - 1, -step):
                iterations += 1
                if iterations > 32_000_000:
                    return
                toc_size = unpack_u64(data, header)[0]
                if toc_size == frame - header - 16:
                    yield header, len(data), "zstd_frame_scan"
                elif (
                    header >= len(_MAGIC)
                    and data[header : header + len(_MAGIC)] == _MAGIC
                    and unpack_u64(data, header + len(_MAGIC))[0]
                    == frame - header - 16 - len(_MAGIC)
                ):
                    yield header, len(data), "zstd_frame_scan"
    # Last resort: aligned scan for a plausible header anywhere.
    limit = min(len(data), MAX_SCAN_BYTES)
    attempts = 0
    for offset in range(0, max(0, limit - 16), 8):
        toc_size = _read_u64(data, offset)
        if toc_size == 0 or toc_size > MAX_TOC_SIZE:
            continue
        body_size = _read_u64(data, offset + 8)
        if offset + 16 + toc_size + body_size > len(data):
            continue
        attempts += 1
        if attempts > MAX_TOC_PARSE_ATTEMPTS:
            return
        yield offset, len(data), "header_scan"


def parse_onefile(data: bytes) -> dict:
    """Parse a onefile payload without decompressing or writing anything.

    Returns ``{"found", "payload_offset", "compression", "files",
    "errors"}`` plus extras (``payload_size``, ``toc_size``, ``body_size``,
    ``body_offset``, ``entry_format``, ``name_encoding``,
    ``total_unpacked_size``, ``method``).  ``compression`` is ``"zstd"``
    or ``None`` for an uncompressed body.  Each file entry has ``name``,
    ``size`` and ``offset`` (offset within the *decompressed* body
    stream), plus ``data_offset`` (absolute offset in ``data`` when the
    body is uncompressed, else ``None``), ``flags``, ``crc32``,
    ``executable``, ``symlink`` and ``link_target``.
    """
    for offset, limit, method in _overlay_candidates(data):
        parsed = _try_payload(data, offset, limit)
        if parsed is not None:
            parsed["method"] = method
            return parsed
    seen = set()
    attempts = 0
    for offset, limit, method in _scan_candidates(data):
        if offset in seen:
            continue
        seen.add(offset)
        attempts += 1
        if attempts > MAX_TOC_PARSE_ATTEMPTS:
            break
        parsed = _try_payload(data, offset, limit)
        if parsed is not None:
            parsed["method"] = method
            return parsed
    return {
        "found": False,
        "is_onefile": False,
        "payload_offset": None,
        "compression": None,
        "files": [],
        "errors": ["onefile_payload_not_found"],
    }


def _zstd_decompress(body: bytes, expected_size: int, timeout: float) -> bytes:
    """Decompress one zstd stream, output capped at ``expected_size``."""
    errors = []
    # 1. The zstandard package, when available.
    try:
        import io

        import zstandard

        reader = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(body))
        output = reader.read(expected_size + 1)
        if len(output) == expected_size:
            return output
        errors.append("zstandard: size %d != expected %d" % (len(output), expected_size))
    except ImportError:
        pass
    except Exception as exc:  # corrupt stream etc.
        errors.append("zstandard: %s" % exc)
    # 2. Python 3.14+ standard library.
    try:
        from compression import zstd as _stdlib_zstd

        output = _stdlib_zstd.decompress(body)
        if len(output) == expected_size:
            return output
        errors.append("compression.zstd: size mismatch")
    except ImportError:
        pass
    except Exception as exc:
        errors.append("compression.zstd: %s" % exc)
    # 3. System libzstd via ctypes, one-shot into a capped buffer.
    try:
        import ctypes
        import ctypes.util

        library = None
        for name in ("zstd", "libzstd.so.1", "libzstd.so", "libzstd.dylib", "zstd.dll"):
            found = ctypes.util.find_library(name) if name == "zstd" else name
            if not found:
                continue
            try:
                library = ctypes.CDLL(found)
                break
            except OSError:
                continue
        if library is not None:
            destination = ctypes.create_string_buffer(expected_size)
            library.ZSTD_decompress.restype = ctypes.c_size_t
            library.ZSTD_isError.restype = ctypes.c_uint
            result = library.ZSTD_decompress(
                destination, expected_size, body, len(body)
            )
            if not library.ZSTD_isError(result) and result == expected_size:
                return destination.raw
            errors.append("libzstd: decompress failed or size mismatch")
    except Exception as exc:
        errors.append("libzstd: %s" % exc)
    # 4. The zstd command line tool, reading at most expected+1 bytes.
    try:
        import shutil
        import subprocess

        executable = shutil.which("zstd")
        if executable:
            process = subprocess.Popen(
                [executable, "-d", "-c", "-q"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            # Feed stdin from a thread and read at most expected+1 bytes,
            # so a hostile frame cannot expand without bound in memory.
            import threading

            def _feed() -> None:
                try:
                    process.stdin.write(body)
                    process.stdin.close()
                except (BrokenPipeError, OSError):
                    pass

            feeder = threading.Thread(target=_feed, daemon=True)
            feeder.start()
            try:
                output = process.stdout.read(expected_size + 1)
                if len(output) > expected_size:
                    process.kill()
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise _OnefileError("zstd_cli_timeout after %ss" % timeout)
            feeder.join(timeout=1)
            if len(output) == expected_size:
                return output
            errors.append("zstd_cli: size %d != expected %d" % (len(output), expected_size))
    except _OnefileError:
        raise
    except Exception as exc:
        errors.append("zstd_cli: %s" % exc)
    raise _OnefileError(
        "zstd_decompress_failed: " + ("; ".join(errors) or "no zstd backend available")
    )


class _OnefileError(Exception):
    pass


def _safe_target(out_dir: Path, name: str) -> Path | None:
    """Resolve ``name`` inside ``out_dir`` or return None if it escapes."""
    if not name or "\x00" in name:
        return None
    normalised = name.replace("\\", "/")
    if normalised.startswith("/") or (len(normalised) > 1 and normalised[1] == ":"):
        return None
    parts = [part for part in normalised.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    target = out_dir.joinpath(*parts)
    try:
        target.resolve().relative_to(out_dir.resolve())
    except (ValueError, RuntimeError):
        return None
    return target


def unpack_onefile(
    data: bytes,
    out_dir,
    *,
    max_total_size: int = MAX_TOTAL_UNPACKED,
    timeout: float = 120.0,
) -> dict:
    """Statically unpack a onefile payload into ``out_dir``.

    Nothing is executed.  Symlink entries are not created (reported as
    ``symlink_skipped`` errors), paths escaping ``out_dir`` are refused,
    CRC32 mismatches are refused, and the total unpacked size is capped
    by ``max_total_size``.  Returns the :func:`parse_onefile` dict plus
    ``"written"``: the list of written file paths as strings.
    """
    result = parse_onefile(data)
    result["written"] = []
    if not result["found"]:
        return result
    total = result["total_unpacked_size"]
    if total > max_total_size:
        result["errors"].append(
            "unpacked_size_limit: %d bytes exceeds limit %d" % (total, max_total_size)
        )
        return result
    body = data[result["body_offset"] : result["body_offset"] + result["body_size"]]
    try:
        if result["compression"] == "zstd":
            body = _zstd_decompress(body, total, timeout)
        elif len(body) != total:
            raise _OnefileError(
                "body_size_mismatch: %d != %d" % (len(body), total)
            )
    except _OnefileError as exc:
        result["errors"].append(str(exc))
        return result
    destination_root = Path(out_dir)
    try:
        destination_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        result["errors"].append("out_dir_create_failed: %s" % exc)
        return result
    for entry in result["files"]:
        name = entry["name"]
        if entry["symlink"]:
            result["errors"].append(
                "symlink_skipped: %s -> %s" % (name, entry["link_target"])
            )
            continue
        target = _safe_target(destination_root, name)
        if target is None:
            result["errors"].append("unsafe_path_refused: %r" % name)
            continue
        content = body[entry["offset"] : entry["offset"] + entry["size"]]
        if len(content) != entry["size"]:
            result["errors"].append("truncated_file_data: %s" % name)
            continue
        if entry["crc32"] is not None:
            actual = binascii.crc32(content) & 0xFFFFFFFF
            # The format stores 1 for a real CRC32 of 0.
            if actual != entry["crc32"] and not (actual == 0 and entry["crc32"] == 1):
                result["errors"].append(
                    "crc32_mismatch: %s (stored %08x, actual %08x)"
                    % (name, entry["crc32"], actual)
                )
                continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            if entry["executable"]:
                os.chmod(target, 0o755)
        except OSError as exc:
            result["errors"].append("write_failed: %s: %s" % (name, exc))
            continue
        result["written"].append(str(target))
    return result
