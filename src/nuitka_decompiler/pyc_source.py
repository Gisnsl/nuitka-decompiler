"""Recover Python source from ``.bytecode``-section ``.pyc`` modules.

Thin stdlib wrapper around the vendored py-cdec 0.1.0 decompiler
(``nuitka_decompiler.vendor.py_cdec``, MIT, see its NOTICE.md).
py-cdec is heuristic best-effort recovery: its output is readable
Python-like source, not a literal reconstruction, and on real
standard-library modules a substantial share does not pass
``py_compile``.  This wrapper therefore verifies every result and
marks invalid output instead of presenting it as success:

* ``ok`` is True only when non-empty source was produced **and** it
  compiles.  Recovered-but-invalid source is still returned (it is
  useful for reading) with ``ok=False`` and a named
  ``recovered_source_syntax_error``.
* Every failure carries a named ``error`` (``pyc_too_large``,
  ``decompile_timeout``, ``marshal_unreadable``, ...); one bad file
  never aborts a batch.
* Per-file size limit and (on Unix main thread) a signal-based
  timeout guard against hangs.  Where signals are unavailable the
  size limit still applies and a warning says the timeout is off.
* ``autopep8`` is optional upstream; its absence only skips
  formatting, it never breaks recovery.

Nothing recovered here is executed or imported; verification is
``compile()`` only.
"""

from __future__ import annotations

import importlib.util
import marshal
import re
import signal
import sys
import tempfile
import time
import threading
import warnings
from pathlib import Path
from types import CodeType

__all__ = [
    "decompile_pyc_bytes",
    "decompile_pyc_file",
    "decompile_bytecode_dir",
    "MAX_PYC_SIZE",
    "DEFAULT_TIMEOUT",
]

MAX_PYC_SIZE = 32 * 1024 * 1024
DEFAULT_TIMEOUT = 30.0

# Known CPython pyc magics -> version, for mismatch warnings only.
_KNOWN_MAGICS = {
    3394: (3, 7),
    3413: (3, 8),
    3425: (3, 9),
    3439: (3, 10),
    3495: (3, 11),
    3531: (3, 12),
    3571: (3, 13),
    # 3627 verified against uv CPython 3.14.10
    # (importlib.util.MAGIC_NUMBER == 2b 0e 0d 0a), 2026-12-21.
    3627: (3, 14),
}


class _DecompileTimeout(BaseException):
    """Per-file deadline expiry.

    Deliberately a BaseException, not an Exception: the vendored
    decompiler wraps per-function work in defensive
    ``except Exception`` fallbacks, and a one-shot SIGALRM raised
    inside one of them was swallowed there, after which that file
    ran on with no timer at all (measured: single stdlib modules
    taking 47-185s under a nominal 30s per-file timeout, and the
    files where it did propagate were misreported as
    ``decompile_failed: ... _DecompileTimeout`` instead of the
    named ``decompile_timeout``).  Only the handler below catches
    this, so the deadline actually bounds every file.
    """


def _result(ok, source, error, warns):
    return {"ok": ok, "source": source, "error": error, "warnings": warns}


def _load_decompiler():
    from .vendor.py_cdec import PycDecompiler

    return PycDecompiler


def _magic_for_version(version) -> bytes | None:
    for magic, known in _KNOWN_MAGICS.items():
        if known == tuple(version):
            return magic.to_bytes(2, "little") + b"\r\n"
    if tuple(version) == sys.version_info[:2]:
        return importlib.util.MAGIC_NUMBER
    return None


def _prepare_pyc_bytes(
    data: bytes, warns: list, python_version=None
) -> bytes | None:
    """Return bytes py-cdec can read as .pyc, or None with a warning.

    Accepts a real .pyc (any known/unknown magic: py-cdec tries header
    sizes itself) or a bare marshal blob (``marshal-bin`` entries from
    bytecode.py).  Bare 3.13/3.14 marshal is detected structurally by
    the vendored decoder and gets its own version's magic header, so
    it decompiles on a mismatched host instead of being garbled by
    host ``marshal``/``dis``; other bare marshal gets the host header.
    ``python_version`` (e.g. ``(3, 14)``) overrides detection.
    """
    if len(data) >= 4 and data[2:4] == b"\r\n":
        magic = int.from_bytes(data[0:2], "little")
        version = _KNOWN_MAGICS.get(magic)
        host = sys.version_info[:2]
        if version is not None and version != host:
            if version in ((3, 13), (3, 14)):
                warns.append(
                    "pyc_magic_version_mismatch: pyc is Python %d.%d, "
                    "host is %d.%d; using cross-version decoder"
                    % (version[0], version[1], host[0], host[1])
                )
            else:
                warns.append(
                    "pyc_magic_version_mismatch: pyc is Python %d.%d, "
                    "host is %d.%d; marshal decoding may fail"
                    % (version[0], version[1], host[0], host[1])
                )
        elif version is None and data[:4] != importlib.util.MAGIC_NUMBER:
            warns.append(
                "pyc_magic_unknown: magic %d not recognised; "
                "attempting header-size heuristics" % magic
            )
        return data
    # Bare marshal payload (no pyc header).
    version = None
    if python_version is not None:
        try:
            version = (int(python_version[0]), int(python_version[1]))
        except Exception:
            version = None
    if version is None:
        try:
            from .vendor.py_cdec.main import detect_marshal_version

            version = detect_marshal_version(data)
        except Exception:
            version = None
    if version is not None:
        magic = _magic_for_version(version)
        if magic is not None:
            warns.append(
                "bare_marshal_payload: Python %d.%d header prepended"
                % version
            )
            return magic + b"\x00" * 12 + data
    try:
        obj = marshal.loads(data)
    except Exception as exc:
        warns.append(
            "marshal_unreadable: %s: %s" % (type(exc).__name__, exc)
        )
        return None
    if not isinstance(obj, CodeType):
        warns.append(
            "marshal_not_code_object: got %s" % type(obj).__name__
        )
        return None
    warns.append("bare_marshal_payload: host pyc header prepended")
    return importlib.util.MAGIC_NUMBER + b"\x00" * 12 + data


def _run_with_timeout(func, timeout, warns):
    """Run func() with a SIGALRM deadline when possible."""
    can_signal = (
        timeout
        and timeout > 0
        and hasattr(signal, "setitimer")
        and threading.current_thread() is threading.main_thread()
    )
    if not can_signal:
        if timeout and timeout > 0:
            warns.append(
                "timeout_unavailable: not on Unix main thread; "
                "only the size limit guards this file"
            )
        return func()

    def handler(signum, frame):
        raise _DecompileTimeout()

    old_handler = signal.signal(signal.SIGALRM, handler)
    signal.setitimer(signal.ITIMER_REAL, timeout)
    try:
        return func()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)


def _safe_stem(name: str) -> str:
    stem = Path(str(name).replace("\\", "/")).stem or "module"
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", stem).strip("._") or "module"
    return stem


def decompile_pyc_bytes(
    data: bytes,
    name: str = "",
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_size: int = MAX_PYC_SIZE,
    python_version=None,
) -> dict:
    """Decompile one .pyc (or bare marshal blob) to Python source.

    Returns ``{"ok", "source", "error", "warnings"}``.  ``ok`` means
    non-empty source that passes ``compile()``; invalid recovered
    source is returned with ``ok=False`` and a named syntax error.
    """
    warns: list = []
    label = name or "<bytecode>"
    if not isinstance(data, (bytes, bytearray)):
        return _result(
            False, "",
            "pyc_not_bytes: %s" % type(data).__name__, warns,
        )
    data = bytes(data)
    if len(data) > max_size:
        return _result(
            False, "",
            "pyc_too_large: %d bytes (limit %d)" % (len(data), max_size),
            warns,
        )
    if len(data) < 12:
        return _result(
            False, "", "pyc_too_small: %d bytes" % len(data), warns
        )
    prepared = _prepare_pyc_bytes(data, warns, python_version)
    if prepared is None:
        reason = warns[-1] if warns else "marshal_unreadable"
        return _result(False, "", reason, warns)

    try:
        pyc_decompiler = _load_decompiler()
    except Exception as exc:  # vendored code missing/broken
        return _result(
            False, "",
            "vendored_py_cdec_unavailable: %s: %s"
            % (type(exc).__name__, exc),
            warns,
        )

    def run():
        with tempfile.TemporaryDirectory(prefix="pyc-source-") as tmp:
            path = Path(tmp) / (_safe_stem(label) + ".pyc")
            path.write_bytes(prepared)
            return str(pyc_decompiler(path))

    try:
        source = _run_with_timeout(run, timeout, warns)
    except _DecompileTimeout:
        return _result(
            False, "",
            "decompile_timeout: exceeded %.1fs" % timeout, warns,
        )
    except RecursionError:
        return _result(
            False, "", "decompile_recursion_limit", warns
        )
    except Exception as exc:
        return _result(
            False, "",
            "decompile_failed: %s: %s" % (type(exc).__name__, exc),
            warns,
        )

    # py-cdec stamps the temp path into its header; name the real one.
    source = re.sub(
        r"^# Source: .*$", "# Source: %s" % label, source,
        count=1, flags=re.MULTILINE,
    )
    body = [
        line for line in source.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not body:
        return _result(False, source, "empty_output", warns)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compile(source, label, "exec")
    except SyntaxError as exc:
        return _result(
            False, source,
            "recovered_source_syntax_error: line %s: %s"
            % (exc.lineno, exc.msg),
            warns,
        )
    except Exception as exc:
        return _result(
            False, source,
            "recovered_source_compile_failed: %s: %s"
            % (type(exc).__name__, exc),
            warns,
        )
    return _result(True, source, None, warns)


def decompile_pyc_file(path, **kwargs) -> dict:
    """Decompile one .pyc file; same result shape as bytes variant."""
    p = Path(path)
    max_size = kwargs.get("max_size", MAX_PYC_SIZE)
    try:
        size = p.stat().st_size
    except OSError as exc:
        return _result(
            False, "", "pyc_unreadable: %s" % exc, []
        )
    if size > max_size:
        return _result(
            False, "",
            "pyc_too_large: %d bytes (limit %d)" % (size, max_size),
            [],
        )
    try:
        data = p.read_bytes()
    except OSError as exc:
        return _result(False, "", "pyc_unreadable: %s" % exc, [])
    return decompile_pyc_bytes(data, name=str(p), **kwargs)


def _safe_relative(name: str) -> Path | None:
    normalised = str(name).replace("\\", "/")
    if len(normalised) > 1 and normalised[1] == ":":
        normalised = normalised[2:]
    parts = [
        part for part in normalised.split("/")
        if part not in ("", ".", "..")
    ]
    if not parts:
        return None
    return Path(*parts)


def assign_output_stems(bytecode_items) -> list:
    """Unique output stem per item, in original order.

    The pipeline shards decompilation across cores; preassigning
    stems with the exact suffix rules below lets shards write in
    parallel without filename collisions -- previously one duplicate
    module name (e.g. importlib/abc.py twice in a onefile payload)
    disabled sharding entirely and hundreds of .pyc files ran on a
    single core, which looked hung on slow devices.
    """
    used: set = set()
    stems = []
    for item in bytecode_items or []:
        name = item.get("name") or "bytecode" if isinstance(item, dict) \
            else "bytecode"
        stem_key = item.get("output_stem")
        if not stem_key:
            relative = _safe_relative(name)
            if relative is None:
                relative = Path(_safe_stem(name))
            if relative.suffix in (".py", ".pyc", ".pyo"):
                relative = relative.with_suffix("")
            stem_key = str(relative)
            suffix = 2
            while stem_key in used:
                stem_key = "%s_%d" % (relative, suffix)
                suffix += 1
        used.add(stem_key)
        stems.append(stem_key)
    return stems


def decompile_bytecode_dir(bytecode_items, out_dir, **kwargs) -> dict:
    """Convert extracted ``.bytecode`` entries to ``.py`` under out_dir.

    ``bytecode_items`` is the list from
    :func:`nuitka_decompiler.bytecode.extract_bytecode`
    (``{"name", "path", "size", "format", "errors"}``).  Each entry
    with readable data gets a ``.py`` mirroring its module path when
    source was recovered; output that fails ``compile()`` is written
    with a warning header, counted under ``failed`` with its named
    error, and the original ``.pyc`` is copied alongside as fallback
    (also for hard failures, where no ``.py`` is written).

    Returns ``{"extracted", "converted", "compiled_ok", "failed",
    "files"}`` where ``converted`` counts entries with recovered
    non-empty source (``compiled_ok`` is the subset that compiles),
    ``failed`` is ``[{"name", "error"}]`` for everything not
    compile-ok, and ``files`` describes each written output.
    """
    destination = Path(out_dir)
    destination.mkdir(parents=True, exist_ok=True)
    items = list(bytecode_items or [])
    # Overall work budget: a onefile payload carries hundreds of
    # stdlib .pyc files; on a slow device the batch must finish with
    # named skips (original .pyc kept) instead of looking hung until
    # the pipeline stage deadline kills the whole stage and loses
    # every result.  Per-file timeouts scale with file size for the
    # same reason (a flat 30s lets a few pathological files eat the
    # batch on slow hardware).
    budget = kwargs.pop("budget_seconds", 300.0)
    deadline = (time.monotonic() + budget
                if budget and budget > 0 else None)
    converted = 0
    compiled_ok = 0
    failed: list = []
    files: list = []
    used: set = set()

    for item in items:
        if not isinstance(item, dict):
            failed.append({
                "name": str(item),
                "error": "bytecode_item_not_dict: %s"
                         % type(item).__name__,
            })
            continue
        name = item.get("name") or "bytecode"
        src_path = item.get("path")
        if not src_path:
            errors = item.get("errors") or []
            failed.append({
                "name": name,
                "error": "; ".join(str(e) for e in errors)
                         or "bytecode_entry_without_path",
            })
            continue
        item_kwargs = dict(kwargs)
        if item.get("python_version") is not None:
            item_kwargs.setdefault(
                "python_version", item["python_version"]
            )
        if deadline is not None and time.monotonic() >= deadline:
            result = _result(
                False, "",
                "decompile_budget_exceeded: batch budget %.0fs "
                "reached; original .pyc kept" % budget, [])
        else:
            if "timeout" not in item_kwargs:
                try:
                    size = Path(src_path).stat().st_size
                except OSError:
                    size = 0
                item_kwargs["timeout"] = min(
                    DEFAULT_TIMEOUT, max(8.0, 5.0 + size / 16384.0))
            result = decompile_pyc_file(src_path, **item_kwargs)
        # decompile_pyc_file names the source by path; prefer module name.
        if result["source"]:
            result["source"] = re.sub(
                r"^# Source: .*$", "# Source: %s" % name,
                result["source"], count=1, flags=re.MULTILINE,
            )

        relative = _safe_relative(name)
        if relative is None:
            relative = Path(_safe_stem(name))
        if relative.suffix in (".py", ".pyc", ".pyo"):
            relative = relative.with_suffix("")
        stem_key = str(relative)
        suffix = 2
        while stem_key in used:
            stem_key = "%s_%d" % (relative, suffix)
            suffix += 1
        used.add(stem_key)
        py_target = destination / (stem_key + ".py")
        pyc_target = destination / (stem_key + ".pyc")

        entry = {
            "name": name,
            "py_path": None,
            "pyc_path": None,
            "compile_ok": bool(result["ok"]),
            "error": result["error"],
            "warnings": result["warnings"],
        }
        has_source = bool(result["source"].strip()) and (
            result["error"] != "empty_output"
        )
        if has_source:
            converted += 1
            text = result["source"]
            if not result["ok"]:
                text = (
                    "# WARNING: recovered source did not pass "
                    "py_compile (%s); kept for reading, original "
                    ".pyc kept alongside.\n" % result["error"]
                ) + text
            try:
                py_target.parent.mkdir(parents=True, exist_ok=True)
                py_target.write_text(text, encoding="utf-8")
                entry["py_path"] = str(py_target)
            except OSError as exc:
                entry["error"] = "write_failed: %s" % exc
                result = dict(result, ok=False, error=entry["error"])
        if result["ok"]:
            compiled_ok += 1
        else:
            failed.append({"name": name, "error": result["error"]})
            # Fallback: keep the .pyc next to whatever was recovered.
            try:
                pyc_target.parent.mkdir(parents=True, exist_ok=True)
                pyc_target.write_bytes(Path(src_path).read_bytes())
                entry["pyc_path"] = str(pyc_target)
            except OSError as exc:
                entry["warnings"] = list(entry["warnings"]) + [
                    "pyc_fallback_copy_failed: %s" % exc
                ]
        files.append(entry)

    return {
        "extracted": len(items),
        "converted": converted,
        "compiled_ok": compiled_ok,
        "failed": failed,
        "files": files,
    }
