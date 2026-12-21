"""Analysis pipeline for nuitka-decompiler.

Stages, in order:

    detect -> onefile unpack -> constants -> bytecode -> bytecode
    source (vendored py-cdec) -> native -> lift -> attribute ->
    bodies -> reconstruct -> reports

Design rules:

* Every sibling module (``detect``, ``onefile``, ``constants``, ``bytecode``,
  ``native``, ``lift``, ``reconstruct``, ``report``) is imported defensively.
  A missing or broken module is recorded as a named error in the result; it
  never takes the whole tool down.
* Every stage runs under a deadline.  A stage that overruns is aborted (where
  the platform allows interrupting it) and recorded; later stages still run.
* A failing stage never kills the remaining stages.
* Progress is reported on stderr (unless quiet); the final summary goes to
  stdout from the CLI.  On a terminal (or with ``--progress``) it is a
  pip-style bar with percent, current stage and ETA; piped stderr gets
  plain stage lines instead of carriage-return noise.
* ``jobs`` is the number of CPU cores / worker *processes* to use.
  Independent stages run concurrently in separate processes (real
  cores, not GIL-bound threads): constants||native,
  bytecode||lift||attribute, bytecode-source||bodies, with the
  bytecode-source and lift stages additionally sharded across
  processes when there is enough work.  Results are merged in a fixed
  order, so output files are byte-identical for any job count.
"""

from __future__ import annotations

import importlib
import inspect
import json
import os
import pickle
import re
import shutil
import sys
import threading
import time
from pathlib import Path

try:  # Unix only; used for hard per-stage deadlines when available.
    import signal
except ImportError:  # pragma: no cover - non-Unix platform
    signal = None  # type: ignore[assignment]

__all__ = ["run_pipeline", "InputError", "DEFAULT_STAGE_TIMEOUT",
           "detect_libraries", "resolve_jobs"]

#: Default per-stage deadline, in seconds.
DEFAULT_STAGE_TIMEOUT = 600.0

_STAGE_LABELS = [
    ("detect", "Detecting format"),
    ("onefile", "Checking onefile payload"),
    ("constants", "Locating constants"),
    ("bytecode", "Extracting embedded bytecode"),
    ("bytecode_source", "Decompiling bytecode to source (py-cdec)"),
    ("native", "Analysing native code"),
    ("lift", "Lifting functions"),
    ("attribute", "Attributing native functions"),
    ("bodies", "Recovering function bodies"),
    ("reconstruct", "Reconstructing Python modules"),
    ("report", "Writing reports"),
]


class InputError(Exception):
    """The input cannot be decompiled at all (missing, empty, source, ...)."""


# --------------------------------------------------------------------------
# Optional libraries
#
# Measured decision (10 real fixtures, module + standalone): the core
# stays dependency-free.
#
# * pyelftools is NOT used: on all 10 samples its section table matched
#   the built-in ELF parser exactly (288/288 sections, 2468/2468 named
#   symbols; the only extra entry per file is the null symbol), while
#   the built-in additionally does what the pipeline actually needs --
#   function discovery (12885 functions incl. .eh_frame FDEs on
#   stripped files), PLT/relocation mapping (1698 stubs) and strings --
#   none of which pyelftools provides.  No measured gain, no dependency.
# * Disassembly is built-in only, no optional native wheel: lift and
#   body recovery run on the pure-Python x86decode (x86-64/x86-32)
#   and armdecode (arm64/arm32) decoders.  The x86 decoder matched
#   reference instruction boundaries exactly on 2,061,308
#   instructions / 11,187 functions (0 unknown) when measured, and
#   the ARM decoder covers the call/branch/string-reference subset
#   lifting needs, so no platform wheel is required on any target --
#   including Termux/Android Python 3.14.  Architectures outside
#   x86-64/x86-32/arm64/arm32 (and big-endian ARM) report lift as
#   unavailable with that limit stated, never an install hint.
# * zstandard stays OPTIONAL (extra ``onefile``): onefile unpacking
#   already falls back to the Python 3.14+ stdlib ``compression.zstd``
#   (so Termux's Python 3.14 is covered without a wheel), then system
#   libzstd, then the ``zstd`` CLI.
# --------------------------------------------------------------------------

_OPTIONAL_LIBRARIES = (
    {
        "name": "zstandard",
        "module": "zstandard",
        "extra": "onefile",
        "role": "zstd decompression of onefile payloads",
        "fallback": "Python 3.14+ stdlib compression.zstd, then "
                    "system libzstd, then the zstd CLI",
    },
)


def _library_status(spec):
    """Probe one optional library; never raises, even on a broken install."""
    status = {
        "name": spec["name"],
        "available": False,
        "version": None,
        "extra": spec["extra"],
        "role": spec["role"],
        "fallback": spec["fallback"],
        "install_hint": 'pip install "nuitka-decompiler[%s]"' % spec["extra"],
        "error": None,
    }
    try:
        module = importlib.import_module(spec["module"])
    except Exception as exc:  # missing, or broken native extension
        status["error"] = "%s: %s" % (type(exc).__name__, exc)
        return status
    status["available"] = True
    version = getattr(module, "__version__", None)
    try:
        from importlib import metadata

        version = metadata.version(spec["name"]) or version
    except Exception:
        pass
    status["version"] = str(version) if version else None
    return status


def detect_libraries():
    """Report optional-library availability (zstandard, stdlib zstd).

    Pure probing: importing a broken optional library is reported, never
    fatal.  The core pipeline runs with every entry unavailable.
    """
    libraries = {spec["name"]: _library_status(spec)
                 for spec in _OPTIONAL_LIBRARIES}
    stdlib_zstd = {"name": "compression.zstd", "available": False,
                   "version": None, "extra": None,
                   "role": "Python 3.14+ stdlib zstd (onefile fallback)",
                   "fallback": None, "install_hint": None, "error": None}
    try:
        importlib.import_module("compression.zstd")
        stdlib_zstd["available"] = True
    except Exception as exc:
        stdlib_zstd["error"] = "%s: %s" % (type(exc).__name__, exc)
    libraries["compression.zstd"] = stdlib_zstd
    return libraries


def _libraries_note(libraries):
    parts = []
    for name in ("zstandard",):
        info = libraries.get(name) or {}
        if info.get("available"):
            parts.append("%s %s" % (name, info.get("version") or "present"))
        else:
            parts.append("%s missing (optional, extra [%s])"
                         % (name, info.get("extra")))
    if (libraries.get("compression.zstd") or {}).get("available"):
        parts.append("stdlib compression.zstd present")
    return "libraries: " + ", ".join(parts)


class _StageTimeout(BaseException):
    """Stage deadline expiry.

    Deliberately a BaseException, not an Exception: sibling stages
    are full of defensive ``except Exception`` fallbacks, and a
    one-shot SIGALRM raised inside one of them was swallowed there,
    after which the stage ran on with no timer at all -- the
    deadline existed on paper but never bounded anything.  Only the
    pipeline's own deadline handlers catch this.
    """


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def _load_module(name, errors):
    """Import a sibling module defensively; record a named error on failure."""
    try:
        return importlib.import_module("." + name, __package__)
    except Exception as exc:  # missing module, syntax error, bad import, ...
        errors.append(
            {
                "stage": name,
                "error": "module unavailable: %s: %s" % (type(exc).__name__, exc),
            }
        )
        return None


def _jsonable(value, _depth=0):
    """Best-effort conversion to JSON-serialisable data (never raises)."""
    if _depth > 12:
        return "<truncated>"
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return {"__bytes__": len(value)}
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {
            str(k): _jsonable(v, _depth + 1) for k, v in list(value.items())[:2000]
        }
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v, _depth + 1) for v in list(value)[:2000]]
    return repr(value)


def _count(value):
    """Count items in the many shapes sibling modules may return."""
    if value is None:
        return 0
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    if isinstance(value, dict):
        for key in ("count", "total", "num", "n"):
            if isinstance(value.get(key), int):
                return value[key]
        return len(value)
    if isinstance(value, (list, tuple, set)):
        return len(value)
    return 0


def _count_constants(constants_result, sections):
    if isinstance(constants_result, dict):
        for key in ("count", "total_constants", "num_constants", "constants_count"):
            if isinstance(constants_result.get(key), int):
                return constants_result[key]
        stats = constants_result.get("stats")
        if isinstance(stats, dict):
            for key in ("count", "total", "constants", "total_constants"):
                if isinstance(stats.get(key), int):
                    return stats[key]
    if isinstance(sections, dict):
        total = 0
        seen_any = False
        for value in sections.values():
            if isinstance(value, (list, tuple, dict)):
                total += len(value)
                seen_any = True
        return total if seen_any else len(sections)
    if isinstance(sections, (list, tuple)):
        total = 0
        seen_any = False
        for section in sections:
            if isinstance(section, dict):
                for key in ("constants", "values", "items", "entries"):
                    if isinstance(section.get(key), (list, tuple, dict)):
                        total += len(section[key])
                        seen_any = True
                        break
                else:
                    if isinstance(section.get("count"), int):
                        total += section["count"]
                        seen_any = True
            elif isinstance(section, (list, tuple)):
                total += len(section)
                seen_any = True
        return total if seen_any else len(sections)
    return 0


def _count_functions(*infos):
    for info in infos:
        if not isinstance(info, dict):
            continue
        for key in ("function_count", "num_functions", "functions_count"):
            if isinstance(info.get(key), int):
                return info[key]
        functions = info.get("functions")
        if isinstance(functions, (list, tuple, dict)):
            return len(functions)
        stats = info.get("stats")
        if isinstance(stats, dict):
            for key in ("functions", "function_count", "num_functions", "lifted"):
                if isinstance(stats.get(key), int):
                    return stats[key]
    return 0


_SAFE_PART = re.compile(r"[^A-Za-z0-9_]+")


def _module_relpath(name, index):
    """Turn a module name into a safe relative ``.py`` path.

    ``pkg.sub.mod`` -> ``pkg/sub/mod.py``; anything that could escape the
    output directory (``..``, ``/``, absolute paths, NULs, ...) is sanitised
    away, and empty/invalid names fall back to ``module_<n>.py``.
    """
    raw = str(name or "").replace("\\", ".").replace("/", ".")
    parts = []
    for part in raw.split("."):
        cleaned = _SAFE_PART.sub("_", part).strip("_")
        if part in ("__main__", "__init__"):
            cleaned = part
        elif cleaned and cleaned[0].isdigit():
            cleaned = "_" + cleaned
        if cleaned:
            parts.append(cleaned)
    if not parts:
        parts = ["module_%d" % index]
    return Path(*parts[:-1], parts[-1] + ".py")


def _write_modules(modules, out_dir, jobs=1):
    """Write reconstructed sources under out_dir; return list of paths.

    Paths are assigned sequentially (deterministic de-duplication);
    only the file writes themselves are parallelised, so contents and
    the returned order are identical for any job count.
    """
    used = set()
    items = modules.items() if isinstance(modules, dict) else []
    planned = []
    for index, (name, source) in enumerate(items):
        rel = _module_relpath(name, index)
        candidate = rel
        suffix = 2
        while str(candidate).lower() in used:
            candidate = rel.with_name("%s_%d.py" % (rel.stem, suffix))
            suffix += 1
        used.add(str(candidate).lower())
        text = source if isinstance(source, str) else repr(source)
        if not text.endswith("\n"):
            text += "\n"
        planned.append((out_dir / candidate, text))

    def _write(entry):
        target, text = entry
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", errors="replace")
        return str(target)

    if jobs > 1 and len(planned) > 1:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=jobs) as pool:
            return list(pool.map(_write, planned))
    return [_write(entry) for entry in planned]


# --------------------------------------------------------------------------
# Stage runner with deadline
# --------------------------------------------------------------------------

def _call_with_deadline(fn, timeout):
    """Call fn() under a deadline; raise _StageTimeout on overrun.

    On Unix in the main thread this uses SIGALRM so Python-level code is
    actually interrupted.  Elsewhere it falls back to a daemon thread: the
    pipeline stops waiting at the deadline even if the stage keeps running
    in the background, so the tool itself never hangs.
    """
    if not timeout or timeout <= 0:
        return fn()

    if (
        signal is not None
        and hasattr(signal, "setitimer")
        and threading.current_thread() is threading.main_thread()
    ):

        def _handler(signum, frame):
            raise _StageTimeout()

        previous = signal.signal(signal.SIGALRM, _handler)
        signal.setitimer(signal.ITIMER_REAL, timeout)
        try:
            return fn()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    box = {}

    def _target():
        try:
            box["value"] = fn()
        except BaseException as exc:  # re-raised in the calling thread
            box["error"] = exc

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise _StageTimeout()
    if "error" in box:
        raise box["error"]
    return box.get("value")


def resolve_jobs(jobs=None):
    """Resolve a requested core count to a sane worker-process count.

    ``None`` means ``min(4, cpu_count)``.  The number is cores actually
    used by parallel stages, capped at 64 to avoid fork-bombing a
    machine on a typo.
    """
    if jobs is None:
        return max(1, min(4, os.cpu_count() or 1))
    return max(1, min(64, int(jobs)))


def _format_eta(seconds):
    if seconds is None or seconds != seconds or seconds < 0:
        return "--:--"
    seconds = int(round(seconds))
    return "%d:%02d" % (seconds // 60, seconds % 60)


class _Progress:
    """pip-style progress bar on stderr.

    Modes: ``auto`` (bar only when stderr is a terminal, plain stage
    lines otherwise), ``always`` (force the bar; on a non-terminal each
    update is its own line so logs stay readable), ``never`` (plain
    stage lines).  ``quiet`` suppresses everything.  Nothing here ever
    touches stdout or output files.  Percent is completed stages /
    total stages; ETA is extrapolated from elapsed time.
    """

    _BAR_WIDTH = 28

    def __init__(self, quiet=False, stream=None, mode="auto"):
        self.quiet = quiet
        self.stream = stream if stream is not None else sys.stderr
        self.total = len(_STAGE_LABELS)
        self.mode = mode if mode in ("auto", "always", "never") else "auto"
        self._isatty = bool(getattr(self.stream, "isatty", lambda: False)())
        self.bar = (not quiet and self.mode != "never"
                    and (self.mode == "always" or self._isatty))
        self._completed = set()
        self._current = {}  # index -> label, for parallel stages
        self._sub = {}  # index -> (done, total) shard sub-progress
        self._started = time.monotonic()
        self._lock = threading.Lock()
        self._bar_drawn = False
        self._rendered_full = False

    # -- rendering ------------------------------------------------------
    def _fraction(self):
        return len(self._completed) / self.total if self.total else 1.0

    def _bar_line(self):
        fraction = self._fraction()
        percent = int(round(100.0 * fraction))
        filled = fraction * self._BAR_WIDTH
        whole = int(filled)
        bar = "━" * whole
        if whole < self._BAR_WIDTH:
            bar += "╸" if filled - whole >= 0.5 else "─"
            bar += "─" * (self._BAR_WIDTH - whole - 1)
        labels = []
        for i in sorted(self._current):
            text = self._current[i]
            sub = self._sub.get(i)
            if sub and sub[1] > 1:
                text = "%s (%d/%d)" % (text, sub[0], sub[1])
            labels.append(text)
        label = " + ".join(labels) if labels else "Done"
        elapsed = time.monotonic() - self._started
        eta = (elapsed * (1.0 - fraction) / fraction
               if 0.0 < fraction < 1.0 else (0.0 if fraction >= 1.0 else None))
        line = "%s %3d%% [%d/%d] %s elapsed %s ETA %s" % (
            bar, percent, len(self._completed), self.total, label,
            _format_eta(elapsed), _format_eta(eta))
        try:
            width = shutil.get_terminal_size().columns
        except Exception:
            width = 100
        if self._isatty and len(line) > width > 20:
            line = line[:width - 1]
        return line

    def _render(self):
        if not self.bar:
            return
        line = self._bar_line()
        if self._isatty:
            self.stream.write("\r\x1b[K" + line)
        else:
            self.stream.write(line + "\n")
        self.stream.flush()
        self._bar_drawn = True
        self._rendered_full = self._fraction() >= 1.0

    def _clear_bar(self):
        if self.bar and self._isatty and self._bar_drawn:
            self.stream.write("\r\x1b[K")
            self._bar_drawn = False
        self._rendered_full = False

    # -- events ---------------------------------------------------------
    def stage(self, index, label):
        """A stage started."""
        if self.quiet:
            return
        with self._lock:
            self._current[index] = label
            if self.bar:
                self._render()
            else:
                percent = int(round(100.0 * self._fraction()))
                self.stream.write(
                    "[%d/%d] %3d%% %s ...\n"
                    % (index, self.total, percent, label))
                self.stream.flush()

    def stage_done(self, index):
        """A stage finished (ok, error or timeout all count)."""
        if self.quiet:
            return
        with self._lock:
            self._current.pop(index, None)
            self._sub.pop(index, None)
            self._completed.add(index)
            self._render()

    def substage(self, index, done, total):
        """Shard sub-progress inside a long stage (never looks hung)."""
        if self.quiet or total <= 1:
            return
        with self._lock:
            self._sub[index] = (done, total)
            if self.bar:
                self._render()
            else:
                self.stream.write(
                    "      %s: %d/%d parts done\n"
                    % (self._current.get(index, "stage"), done, total))
                self.stream.flush()

    def tick(self):
        """Heartbeat redraw so elapsed time visibly advances."""
        if self.quiet or not self.bar:
            return
        with self._lock:
            self._render()

    def note(self, message):
        if self.quiet:
            return
        with self._lock:
            self._clear_bar()
            self.stream.write("      %s\n" % message)
            self.stream.flush()
            self._render()

    def done(self):
        if self.quiet:
            return
        with self._lock:
            self._completed = set(range(1, self.total + 1))
            self._current.clear()
            if self.bar:
                if not self._rendered_full:
                    self._render()
                if self._isatty:
                    self.stream.write("\n")
                    self.stream.flush()
            else:
                self.stream.write(
                    "[%d/%d] 100%% Done\n" % (self.total, self.total))
                self.stream.flush()


# --------------------------------------------------------------------------
# Parallel stage execution (worker processes = real cores)
# --------------------------------------------------------------------------

_WORKER_CONTEXT = {}
_MISSING = object()  # shard slot not yet filled (order preservation)


def _worker_init(context=None):
    """Set shared read-only context; silence worker stdout/stderr.

    With fork the context (binary data, sections, native info) is
    inherited copy-on-write instead of being pickled into every task;
    with spawn it is pickled once per worker.  Workers must never
    pollute the parent's stdout/stderr (progress/summary channels).
    """
    global _WORKER_CONTEXT
    _WORKER_CONTEXT = context or {}
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
    except Exception:
        pass


def _call_sibling(task):
    """Top-level worker: run one stage task against the shared context.

    Task kinds keep large shared inputs (binary, sections, native
    info) out of the per-task pickle.  Returns ``("ok", value)`` or
    ``("error", type_name, message)`` so unpicklable exceptions in
    sibling code cannot break the pool.
    """
    ctx = _WORKER_CONTEXT
    try:
        kind = task[0]
        if kind == "call":
            _kind, module_name, func_name, args, kwargs = task
            module = importlib.import_module("." + module_name, __package__)
            return ("ok", getattr(module, func_name)(*args, **kwargs))
        module = importlib.import_module("." + kind, __package__)
        if kind == "constants":
            return ("ok", module.locate_and_parse(ctx["data"], ctx["fmt"]))
        if kind == "native":
            return ("ok", module.analyze_native(
                ctx["path"], ctx["data"], ctx["fmt"]))
        if kind == "bytecode":
            _kind, out_dir, python_version = task
            return ("ok", module.extract_bytecode(
                ctx["sections"], out_dir, python_version=python_version))
        if kind == "lift":
            _kind, functions = task
            native_info = ctx["native_info"]
            if functions is not None and isinstance(native_info, dict):
                native_info = dict(native_info, functions=functions)
            return ("ok", module.lift_functions(
                ctx["path"], ctx["data"], ctx["fmt"], native_info,
                constants_sections=ctx["sections"]))
        if kind == "attribute":
            return ("ok", module.attribute_functions(
                ctx["data"], ctx["fmt"], ctx["native_info"],
                ctx["sections"]))
        if kind == "pyc_source":
            _kind, items, out_dir = task
            return ("ok", module.decompile_bytecode_dir(items, out_dir))
        if kind == "bodies":
            _kind, attribution, kwargs = task
            return ("ok", module.recover_bodies(
                ctx["data"], ctx["fmt"], ctx["native_info"],
                ctx["attribution"] if attribution is None else attribution,
                ctx["sections"], **kwargs))
        return ("error", "ValueError", "unknown stage task %r" % (kind,))
    except BaseException as exc:  # reported, never raised across pool
        return ("error", type(exc).__name__, str(exc))


def _jobs_kwargs(fn, jobs):
    """Pass ``jobs`` only to sibling functions that explicitly accept it.

    This is the interface for internally-parallel stages (e.g. a
    future ``recover_bodies(..., jobs=n)``): pipeline forwards the
    core count when the parameter exists and stays compatible when
    it does not.
    """
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    return {"jobs": jobs} if "jobs" in params else {}


def _chunks(items, count):
    """Split items into at most ``count`` contiguous, near-equal chunks."""
    items = list(items)
    if count <= 1 or len(items) <= 1:
        return [items] if items else []
    count = min(count, len(items))
    size, extra = divmod(len(items), count)
    chunks, start = [], 0
    for i in range(count):
        end = start + size + (1 if i < extra else 0)
        chunks.append(items[start:end])
        start = end
    return [c for c in chunks if c]


def _merge_lift_results(shard_results, total_functions):
    """Merge sharded lift results in shard order (deterministic)."""
    if not shard_results:
        return None
    if not any(isinstance(r, dict) and r.get("available")
               for r in shard_results):
        return shard_results[0]
    functions = []
    for result in shard_results:
        if isinstance(result, dict):
            functions.extend(result.get("functions") or [])
    reason = None
    if total_functions > 4000:  # lift's own cap, replicated exactly
        reason = ("function list truncated to %d of %d for lifting"
                  % (4000, total_functions))
    return {"available": True, "reason": reason, "functions": functions}


def _merge_pyc_results(shard_results):
    """Merge sharded bytecode-source results in shard order."""
    merged = {"extracted": 0, "converted": 0, "compiled_ok": 0,
              "failed": [], "files": []}
    for result in shard_results:
        if not isinstance(result, dict):
            continue
        for key in ("extracted", "converted", "compiled_ok"):
            if isinstance(result.get(key), int):
                merged[key] += result[key]
        merged["failed"].extend(result.get("failed") or [])
        merged["files"].extend(result.get("files") or [])
    return merged


def _weighted_chunks(items, weights, count):
    """Contiguous chunks balanced by weight (order preserved)."""
    items = list(items)
    if count <= 1 or len(items) <= 1:
        return [items] if items else []
    count = min(count, len(items))
    total = sum(weights) or len(items)
    target = total / count
    chunks, current, current_weight = [], [], 0
    for item, weight in zip(items, weights):
        if current and len(chunks) < count - 1 \
                and current_weight + weight > target \
                and current_weight >= target / 2:
            chunks.append(current)
            current, current_weight = [], 0
        current.append(item)
        current_weight += weight
    if current:
        chunks.append(current)
    return chunks


def _merge_bodies_results(shard_results, shard_keys):
    """Merge sharded body-recovery results in shard order.

    ``shard_keys`` is each shard's [(module, qualname), ...] in order,
    used to separate per-function unknowns (kept in original order)
    from shared prefix unknowns (de-duplicated, e.g. the inferred
    global-constants note every shard would otherwise repeat).
    """
    if not shard_results:
        return None
    if not any(isinstance(r, dict) and r.get("available")
               for r in shard_results):
        return shard_results[0]
    bodies = {}
    prefix, per_function = [], []
    for result, keys in zip(shard_results, shard_keys):
        if not isinstance(result, dict):
            continue
        bodies.update(result.get("bodies") or {})
        markers = tuple("%s:%s: " % key for key in keys)
        for unknown in result.get("unknowns") or []:
            if markers and str(unknown).startswith(markers):
                per_function.append(unknown)
            elif unknown not in prefix:
                prefix.append(unknown)
    return {
        "available": bool(bodies),
        "reason": ("%d attributed function(s) processed" % len(bodies)
                   if bodies else "no attributed functions"),
        "bodies": bodies,
        "unknowns": prefix + per_function,
    }


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------

def validate_input(input_path):
    """Return (Path, data) or raise InputError with an honest message."""
    path = Path(input_path)
    if path.suffix.lower() in (".py", ".pyw"):
        raise InputError(
            "input is a Python source file (%s), not a compiled Nuitka "
            "binary; there is nothing to decompile. Pass the compiled "
            "executable or extension module instead." % path.name
        )
    if not path.exists():
        raise InputError("input file does not exist: %s" % path)
    if not path.is_file():
        raise InputError("input is not a regular file: %s" % path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise InputError("cannot read input file %s: %s" % (path, exc))
    if not data:
        raise InputError("input file is empty: %s" % path)
    return path, data


def _find_main_executable(unpack_result, unpack_dir, input_path):
    """Best-effort: locate the main program inside an unpacked onefile tree."""
    if isinstance(unpack_result, dict):
        for key in ("main_executable", "executable", "main", "entry_point", "program"):
            value = unpack_result.get(key)
            if isinstance(value, str) and value:
                for candidate in (Path(value), unpack_dir / value):
                    if candidate.is_file():
                        return candidate
    if not unpack_dir.is_dir():
        return None
    skip_suffixes = {".dll", ".so", ".dylib", ".pyd", ".py", ".txt", ".json", ".md"}
    candidates = []
    for root, _dirs, files in os.walk(unpack_dir):
        for name in files:
            candidate = Path(root) / name
            if candidate.suffix.lower() in skip_suffixes:
                continue
            try:
                size = candidate.stat().st_size
            except OSError:
                continue
            if size == 0:
                continue
            stem_match = candidate.stem.lower() == input_path.stem.lower()
            executable = os.access(candidate, os.X_OK) or candidate.suffix.lower() == ".exe"
            candidates.append((stem_match, executable, size, candidate))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    return candidates[0][3]


def _fallback_reports(out_dir, result):
    """Minimal report.json/report.md if the report module is unavailable."""
    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    json_path.write_text(
        json.dumps(_jsonable(result), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    stats = result.get("stats") or {}
    lines = [
        "# nuitka-decompiler report",
        "",
        "- Input: `%s`" % result.get("input", ""),
        "- Output: `%s`" % result.get("output_dir", ""),
        "- Modules reconstructed: %s" % stats.get("modules", 0),
        "- Functions: %s" % stats.get("functions", 0),
        "- Constants: %s" % stats.get("constants", 0),
        "",
    ]
    if result.get("warnings"):
        lines.append("## Warnings")
        lines += ["- %s" % w for w in result["warnings"]] + [""]
    if result.get("errors"):
        lines.append("## Errors")
        lines += [
            "- [%s] %s" % (e.get("stage", "?"), e.get("error", ""))
            for e in result["errors"]
        ] + [""]
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return {"json": str(json_path), "md": str(md_path)}


# --------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------

def run_pipeline(input_path, output_dir, quiet=False,
                 stage_timeout=DEFAULT_STAGE_TIMEOUT, jobs=None,
                 progress_mode="auto"):
    """Run the full pipeline.  Returns the result dict.

    ``jobs`` is the number of CPU cores / worker processes for
    parallel stages (default ``min(4, cpu_count)``; 1 = sequential).
    Output files are byte-identical for any job count.
    ``progress_mode`` is ``"auto"`` / ``"always"`` / ``"never"`` for
    the stderr progress bar (``quiet`` suppresses all progress).

    Raises InputError for inputs that must be rejected outright (missing,
    empty, or a .py source file) before any output is created.
    """
    path, data = validate_input(input_path)
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    jobs = resolve_jobs(jobs)

    progress = _Progress(quiet=quiet, mode=progress_mode)
    errors = []
    warnings = []
    stage_records = []

    libraries = detect_libraries()

    result = {
        "tool": "nuitka-decompiler",
        "libraries": libraries,
        "input": str(path),
        "input_size": len(data),
        "output_dir": str(out_dir),
        "format": {},
        "warnings": warnings,
        "errors": errors,
        "stages": stage_records,
        "onefile": None,
        "constants": None,
        "bytecode": [],
        "bytecode_source": None,
        "native": None,
        "attribution": None,
        "bodies": None,
        "lift": None,
        "modules": [],
        "module_files": [],
        "reports": {},
        "stats": {"modules": 0, "functions": 0, "constants": 0, "bytecode": 0},
    }

    def _record_stage(index, name, status, started, error=None):
        if error:
            errors.append({"stage": name, "error": error})
        stage_records.append(
            {
                "stage": name,
                "status": status,
                "seconds": round(time.monotonic() - started, 3),
                "_index": index,
            }
        )

    def run_stage(index, name, label, fn, default=None):
        progress.stage(index, label)
        started = time.monotonic()
        status, error = "ok", None
        try:
            value = _call_with_deadline(fn, stage_timeout)
        except _StageTimeout:
            status = "timeout"
            error = ("stage timed out after %.0fs and was aborted"
                     % stage_timeout)
            progress.note("timed out after %.0fs; continuing" % stage_timeout)
            value = default
        except Exception as exc:
            status = "error"
            error = "%s: %s" % (type(exc).__name__, exc)
            progress.note("failed: %s" % error)
            value = default
        _record_stage(index, name, status, started, error)
        progress.stage_done(index)
        return value

    def run_group(specs, context=None):
        """Run independent stages concurrently in worker processes.

        ``specs``: list of dicts with index/name/label/default, a
        ``tasks`` list (see ``_call_sibling`` kinds) and an optional
        ``merge`` callable combining shard results into the stage
        value.  ``context`` holds large shared read-only inputs handed
        to workers once (fork: copy-on-write), not pickled per task.
        With jobs == 1, tiny inputs, or unpicklable tasks the same
        specs run sequentially in-process.  Either way stage records
        and errors are appended in spec order and values are identical:
        parallelism changes speed, never output.  A stage that exceeds
        its deadline has its pool terminated; the pipeline continues.
        """
        values = {}
        if not specs:
            return values
        flat = []
        for pos, spec in enumerate(specs):
            for task in spec["tasks"]:
                flat.append((pos, task))
        parallel = jobs > 1 and len(flat) > 1 and len(data) > 262144
        if parallel:
            try:
                pickle.dumps([task for _pos, task in flat])
            except Exception:
                parallel = False
        started = time.monotonic()
        for spec in specs:
            progress.stage(spec["index"], spec["label"])
        shard_results = {pos: [] for pos in range(len(specs))}
        failures = {}  # spec_pos -> (status, error)
        durations = {}
        if parallel:
            import multiprocessing as mp

            mp_context = mp.get_context(
                "fork" if "fork" in mp.get_all_start_methods() else "spawn")
            pool = None
            try:
                pool = mp_context.Pool(
                    processes=min(jobs, len(flat)),
                    initializer=_worker_init, initargs=(context,))
                counters = {}
                async_results = []
                for pos, task in flat:
                    task_idx = counters.get(pos, 0)
                    counters[pos] = task_idx + 1
                    async_results.append(
                        (pos, task_idx,
                         pool.apply_async(_call_sibling, (task,))))
                pool.close()
                deadline = (started + stage_timeout
                            if stage_timeout and stage_timeout > 0 else None)
                # Poll instead of blocking on the first result: shard
                # completions update sub-progress as they land and a
                # heartbeat redraws elapsed time, so a long stage on
                # a slow device never looks frozen at one percent.
                pending = list(async_results)
                done_tasks = {pos: 0 for pos in range(len(specs))}
                last_tick = time.monotonic()
                while pending:
                    if deadline is not None \
                            and time.monotonic() >= deadline:
                        for pos, _idx, _ar in pending:
                            failures.setdefault(
                                pos, ("timeout",
                                      "stage timed out after %.0fs and "
                                      "was aborted" % stage_timeout))
                        pool.terminate()
                        pending = []
                        break
                    progressed = False
                    for pos, task_idx, async_result in list(pending):
                        if not async_result.ready():
                            continue
                        pending.remove((pos, task_idx, async_result))
                        progressed = True
                        try:
                            outcome = async_result.get(timeout=0)
                        except Exception as exc:  # pool/worker failure
                            failures.setdefault(
                                pos, ("error", "%s: %s"
                                      % (type(exc).__name__, exc)))
                            continue
                        if outcome[0] == "ok":
                            # Slot by task index: completion order
                            # must never change merge order/output.
                            slots = shard_results[pos]
                            while len(slots) <= task_idx:
                                slots.append(_MISSING)
                            slots[task_idx] = outcome[1]
                        else:
                            failures.setdefault(
                                pos, ("error", "%s: %s"
                                      % (outcome[1], outcome[2])))
                        done_tasks[pos] += 1
                        progress.substage(
                            specs[pos]["index"], done_tasks[pos],
                            len(specs[pos]["tasks"]))
                        if done_tasks[pos] \
                                >= len(specs[pos]["tasks"]):
                            durations[pos] = time.monotonic() - started
                            progress.stage_done(specs[pos]["index"])
                    if not progressed:
                        time.sleep(0.2)
                    if time.monotonic() - last_tick >= 2.0:
                        progress.tick()
                        last_tick = time.monotonic()
                pool.join()
            except Exception:
                # Pool itself failed: fall through to sequential below.
                if pool is not None:
                    try:
                        pool.terminate()
                        pool.join()
                    except Exception:
                        pass
                parallel = False
        if not parallel:
            # Sequential path (jobs == 1 or fallback): identical calls,
            # identical merge, in spec order.
            global _WORKER_CONTEXT
            previous_context = _WORKER_CONTEXT
            _WORKER_CONTEXT = context or {}
            shard_results = {pos: [] for pos in range(len(specs))}
            failures = {}
            durations = {}
            try:
                for pos, task in flat:
                    if pos in failures:
                        continue
                    task_started = time.monotonic()
                    try:
                        outcome = _call_with_deadline(
                            lambda task=task: _call_sibling(task),
                            stage_timeout)
                    except _StageTimeout:
                        failures[pos] = (
                            "timeout",
                            "stage timed out after %.0fs and was aborted"
                            % stage_timeout)
                        continue
                    durations[pos] = durations.get(pos, 0.0) + \
                        (time.monotonic() - task_started)
                    if outcome[0] == "ok":
                        shard_results[pos].append(outcome[1])
                    else:
                        failures[pos] = ("error", "%s: %s"
                                         % (outcome[1], outcome[2]))
            finally:
                _WORKER_CONTEXT = previous_context
            for spec in specs:
                progress.stage_done(spec["index"])
        for pos in shard_results:
            shard_results[pos] = [
                value for value in shard_results[pos]
                if value is not _MISSING]
        for pos, spec in enumerate(specs):
            if pos not in failures \
                    and len(shard_results[pos]) < len(spec["tasks"]):
                failures[pos] = (
                    "timeout",
                    "stage timed out after %.0fs and was aborted"
                    % stage_timeout)
            spec_started = time.monotonic() - durations.get(
                pos, time.monotonic() - started)
            if pos in failures:
                status, error = failures[pos]
                progress.note("%s: %s" % (spec["name"], error))
                _record_stage(spec["index"], spec["name"], status,
                              spec_started, error)
                values[spec["name"]] = spec.get("default")
                progress.stage_done(spec["index"])
            else:
                merge = spec.get("merge")
                values[spec["name"]] = (
                    merge(shard_results[pos]) if merge
                    else shard_results[pos][0])
                _record_stage(spec["index"], spec["name"], "ok",
                              spec_started)
        return values


    progress.note(_libraries_note(libraries))
    progress.note("jobs: %d core(s)%s"
                  % (jobs, "" if jobs > 1 else " (sequential)"))

    # -- 1. detect ---------------------------------------------------------
    detect = _load_module("detect", errors)
    fmt = {}
    if detect is not None:
        fmt = run_stage(
            1, "detect", "Detecting format",
            lambda: detect.detect_format(data, str(path)), default={},
        ) or {}
    else:
        progress.stage(1, "Detecting format")
        progress.note("detect module unavailable; continuing with defaults")
        progress.stage_done(1)
    if not isinstance(fmt, dict):
        fmt = {"raw": _jsonable(fmt)}
    result["format"] = _jsonable(fmt)
    if fmt.get("format"):
        progress.note(
            "format=%s arch=%s bits=%s nuitka=%s onefile=%s python=%s"
            % (
                fmt.get("format"),
                fmt.get("arch"),
                fmt.get("bits"),
                fmt.get("is_nuitka"),
                fmt.get("is_onefile"),
                fmt.get("python_version"),
            )
        )
    if not fmt.get("is_nuitka"):
        warnings.append(
            "input does not look like a Nuitka binary; continuing with "
            "generic analysis, results may be partial"
        )
        progress.note("warning: not recognised as Nuitka; continuing anyway")

    # -- 2. onefile --------------------------------------------------------
    analysis_path, analysis_data, analysis_fmt = path, data, fmt
    onefile = _load_module("onefile", errors)
    if onefile is not None:

        def _onefile_stage():
            parsed = onefile.parse_onefile(data)
            found = bool(fmt.get("is_onefile"))
            if isinstance(parsed, dict):
                found = found or bool(
                    parsed.get("is_onefile")
                    or parsed.get("found")
                    or parsed.get("has_payload")
                    or parsed.get("payload")
                    or parsed.get("files")
                )
            if not found:
                return {"parsed": _jsonable(parsed), "unpacked": None}
            unpack_dir = out_dir / "onefile"
            unpack_dir.mkdir(parents=True, exist_ok=True)
            unpacked = onefile.unpack_onefile(data, str(unpack_dir))
            return {
                "parsed": _jsonable(parsed),
                "unpacked": _jsonable(unpacked),
                "_unpacked_raw": unpacked,
                "_unpack_dir": str(unpack_dir),
            }

        onefile_result = run_stage(
            2, "onefile", "Checking onefile payload", _onefile_stage, default=None
        )
        if isinstance(onefile_result, dict):
            unpacked_raw = onefile_result.pop("_unpacked_raw", None)
            unpack_dir = onefile_result.pop("_unpack_dir", None)
            result["onefile"] = onefile_result
            if unpacked_raw is not None and unpack_dir:
                # The payload was really there and unpacked, whatever
                # the cheap header/trailer heuristic said beforehand.
                fmt["is_onefile"] = True
                if isinstance(result.get("format"), dict):
                    result["format"]["is_onefile"] = True
                progress.note("onefile payload unpacked to %s" % unpack_dir)
                main_exe = _find_main_executable(
                    unpacked_raw, Path(unpack_dir), path
                )
                if main_exe is not None:
                    try:
                        main_data = main_exe.read_bytes()
                    except OSError:
                        main_data = b""
                    if main_data:
                        analysis_path, analysis_data = main_exe, main_data
                        result["onefile"]["main_executable"] = str(main_exe)
                        progress.note(
                            "analysing extracted main program: %s" % main_exe.name
                        )
                        if detect is not None:
                            try:
                                redetected = _call_with_deadline(
                                    lambda: detect.detect_format(
                                        analysis_data, str(analysis_path)
                                    ),
                                    stage_timeout,
                                )
                                if isinstance(redetected, dict) and redetected:
                                    analysis_fmt = redetected
                                    result["format"] = _jsonable(redetected)
                                    # The outer file is the onefile; the
                                    # extracted program is not.
                                    result["format"]["is_onefile"] = True
                                    result["format"]["extracted_program"] = \
                                        _jsonable(redetected)
                            except _StageTimeout:
                                errors.append(
                                    {
                                        "stage": "detect",
                                        "error": "re-detect of extracted "
                                        "program timed out after %.0fs"
                                        % stage_timeout,
                                    }
                                )
                            except Exception as exc:
                                errors.append(
                                    {
                                        "stage": "detect",
                                        "error": "re-detect of extracted program "
                                        "failed: %s: %s"
                                        % (type(exc).__name__, exc),
                                    }
                                )
    else:
        progress.stage(2, "Checking onefile payload")
        progress.note("onefile module unavailable; skipping")
        progress.stage_done(2)

    if fmt.get("is_onefile") \
            and not libraries["zstandard"]["available"] \
            and not libraries["compression.zstd"]["available"]:
        warnings.append(
            "zstandard is not installed and this Python has no stdlib "
            "compression.zstd (3.14+); onefile unpacking fell back to "
            "system libzstd / the zstd CLI if present. To install the "
            "package: " + libraries["zstandard"]["install_hint"]
        )

    python_version = analysis_fmt.get("python_version") or fmt.get("python_version")

    # -- 3+6. constants || native (independent: parallel processes) -------
    constants_mod = _load_module("constants", errors)
    native_mod = _load_module("native", errors)
    sections = None
    constants_result = None
    native_info = None
    specs = []
    if constants_mod is not None:
        specs.append({
            "index": 3, "name": "constants", "label": "Locating constants",
            "tasks": [("constants",)], "default": None,
        })
    else:
        progress.stage(3, "Locating constants")
        progress.note("constants module unavailable; skipping")
        progress.stage_done(3)
    if native_mod is not None:
        specs.append({
            "index": 6, "name": "native", "label": "Analysing native code",
            "tasks": [("native",)], "default": None,
        })
    else:
        progress.stage(6, "Analysing native code")
        progress.note("native module unavailable; skipping")
        progress.stage_done(6)
    group = run_group(specs, context={
        "data": analysis_data, "fmt": analysis_fmt,
        "path": str(analysis_path)})
    constants_result = group.get("constants")
    native_info = group.get("native")
    if isinstance(constants_result, dict):
        sections = constants_result.get("sections")
        for err in constants_result.get("errors") or []:
            errors.append({"stage": "constants", "error": str(err)})
        summary = {
            k: _jsonable(v)
            for k, v in constants_result.items()
            if k != "sections"
        }
        summary["sections"] = _count(sections)
        result["constants"] = summary
        progress.note(
            "found=%s offset=%s method=%s sections=%s"
            % (
                constants_result.get("found"),
                constants_result.get("offset"),
                constants_result.get("method"),
                _count(sections),
            )
        )
    elif constants_result is not None:
        result["constants"] = _jsonable(constants_result)
    # A fully-decoded constants blob chain is itself strong Nuitka
    # evidence (PE/Mach-O containers may carry no marker strings).
    if isinstance(constants_result, dict) and constants_result.get("found") \
            and sections:
        for _fmt in (fmt, analysis_fmt):
            if isinstance(_fmt, dict) and not _fmt.get("is_nuitka"):
                _fmt["is_nuitka"] = True
                _fmt.setdefault("nuitka_evidence", []).append(
                    "constants blob chain decoded at offset 0x%x "
                    "(%d sections)" % (
                        constants_result.get("offset") or 0, len(sections)))
        if isinstance(result.get("format"), dict):
            result["format"]["is_nuitka"] = True
        warnings[:] = [
            w for w in warnings
            if not w.startswith("input does not look like a Nuitka binary")
        ]
    constants_count = _count_constants(constants_result, sections)
    if native_mod is not None:
        result["native"] = _jsonable(native_info)
        progress.note("native functions: %d" % _count_functions(native_info))

    # -- 4+7+8. bytecode || lift || attribute (parallel processes) --------
    bytecode_mod = _load_module("bytecode", errors)
    lift_mod = _load_module("lift", errors)
    attribute_mod = _load_module("attribute", errors)
    bytecode_items = []
    lifted = None
    attribution = None
    specs = []
    if bytecode_mod is not None:
        bytecode_dir = out_dir / "bytecode"
        bytecode_dir.mkdir(parents=True, exist_ok=True)
        specs.append({
            "index": 4, "name": "bytecode",
            "label": "Extracting embedded bytecode",
            "tasks": [("bytecode", str(bytecode_dir), python_version)],
            "default": [],
        })
    else:
        progress.stage(4, "Extracting embedded bytecode")
        progress.note("bytecode module unavailable; skipping")
        progress.stage_done(4)
    if lift_mod is not None:
        lift_spec = {
            "index": 7, "name": "lift", "label": "Lifting functions",
            "tasks": [("lift", None)],
            "default": None,
        }
        functions = (native_info or {}).get("functions") \
            if isinstance(native_info, dict) else None
        if jobs > 1 and isinstance(functions, list) \
                and len(functions) >= 400:
            # Shard lift by function ranges across the remaining cores
            # (bytecode + attribute occupy two slots of the group).
            total_functions = len(functions)
            capped = functions[:4000]
            shard_count = max(1, jobs - 2)
            lift_spec["tasks"] = [
                ("lift", chunk)
                for chunk in _chunks(capped, shard_count)
            ]
            lift_spec["merge"] = (
                lambda shards, total=total_functions:
                _merge_lift_results(shards, total))
        specs.append(lift_spec)
    else:
        progress.stage(7, "Lifting functions")
        progress.note("lift module unavailable; skipping")
        progress.stage_done(7)
    if attribute_mod is not None:
        specs.append({
            "index": 8, "name": "attribute",
            "label": "Attributing native functions",
            "tasks": [("attribute",)],
            "default": None,
        })
    else:
        progress.stage(8, "Attributing native functions")
        progress.note("attribute module unavailable; skipping")
        progress.stage_done(8)
    group = run_group(specs, context={
        "data": analysis_data, "fmt": analysis_fmt,
        "path": str(analysis_path), "sections": sections,
        "native_info": native_info})
    bytecode_items = group.get("bytecode") or []
    if not isinstance(bytecode_items, list):
        bytecode_items = [bytecode_items]
    if bytecode_mod is not None:
        result["bytecode"] = _jsonable(bytecode_items)
        progress.note("bytecode entries: %d" % len(bytecode_items))
    lifted = group.get("lift")
    if lift_mod is not None:
        result["lift"] = _jsonable(lifted)
        progress.note("lifted functions: %d"
                      % _count_functions(lifted, native_info))
        if isinstance(lifted, dict) and not lifted.get("available"):
            # Built-in decoders only: unavailability is an
            # architecture limit, stated plainly, with no install
            # hint -- there is nothing extra to install.
            warnings.append(
                "lift events unavailable: %s; native analysis, "
                "constants and body recovery still ran with the "
                "built-in decoders"
                % (lifted.get("reason") or "no reason reported")
            )
    attribution = group.get("attribute")
    if isinstance(attribution, dict):
        attributed = sum(
            len((m or {}).get("functions") or [])
            for m in (attribution.get("modules") or {}).values())
        result["attribution"] = _jsonable(attribution)
        result["attribution"]["attributed"] = attributed
        # Denominator: Python code records in the attributed
        # modules (not native subroutines, which would make the
        # ratio meaningless).
        module_names = set((attribution.get("modules") or {}).keys())
        total_records = 0
        for section in sections or []:
            if isinstance(section, dict) and \
                    section.get("name") in module_names:
                total_records += sum(
                    1 for c in (section.get("constants") or [])
                    if hasattr(c, "qualname"))
        result["attribution"]["total"] = total_records
        progress.note("attributed native functions: %d" % attributed)

    # -- 5+9. bytecode source || bodies (parallel processes) --------------
    pyc_source_mod = _load_module("pyc_source", errors)
    bodies_mod = _load_module("bodies", errors)
    bodies_result = None
    bodies_accepts_jobs = bool(
        bodies_mod is not None
        and _jobs_kwargs(bodies_mod.recover_bodies, jobs))
    bodies_will_run = bodies_mod is not None and attribution is not None
    attributed_count = 0
    if isinstance(attribution, dict) \
            and isinstance(attribution.get("modules"), dict):
        for _info in attribution["modules"].values():
            if isinstance(_info, dict):
                attributed_count += len(_info.get("functions") or [])
    # Core allocation between the two stages in this group.  The
    # previous rule sharded .pyc decompilation only when bodies did
    # *not* accept jobs -- but recover_bodies does accept jobs, so
    # sharding never happened: hundreds of embedded stdlib .pyc
    # files ran sequentially on one core while the bodies worker's
    # own nested pool finished its handful of functions and idled,
    # and the group sat at [5/11]+[9/11] until the stage deadline.
    # Now the cores are split by where the work is: .pyc shards get
    # every core but the bodies slot (half when both sides are
    # large), and bodies' nested pool gets exactly the cores the
    # .pyc shards are not using, so the group never oversubscribes
    # and never leaves cores idle.  Allocation changes speed only:
    # shard merge order and bodies results are identical either way.
    pyc_will_run = pyc_source_mod is not None and bool(bytecode_items)
    if not pyc_will_run or jobs <= 1 or len(bytecode_items) < 8:
        pyc_workers = 1
    elif not bodies_will_run:
        pyc_workers = jobs
    elif attributed_count > 64 and len(bytecode_items) >= 64:
        pyc_workers = max(1, jobs // 2)
    else:
        pyc_workers = max(1, jobs - 1)
    if bodies_accepts_jobs:
        bodies_core_count = jobs if not pyc_will_run else max(
            1, jobs - pyc_workers)
        bodies_jobs = {"jobs": bodies_core_count}
    else:
        bodies_jobs = {}
    specs = []
    if pyc_will_run:
        pyc_spec = {
            "index": 5, "name": "bytecode_source",
            "label": "Decompiling bytecode to source (py-cdec)",
            "tasks": [("pyc_source", bytecode_items,
                       str(out_dir / "bytecode_source"))],
            "default": None,
        }
        if jobs > 1 and len(bytecode_items) >= 8:
            # Shard .pyc decompilation across cores.  Output stems
            # are preassigned in original order (duplicate module
            # names get the same _2/_3 suffixes the sequential path
            # assigns), so shards never collide on filenames.  The
            # old uniqueness gate meant ONE duplicate name in a
            # 318-file onefile payload disabled sharding entirely
            # and a single core did all the work.  Many more shards
            # than workers (still contiguous, so the merge restores
            # the original order exactly): per-file cost varies by
            # orders of magnitude, and one shard per worker left the
            # worker holding the heavy modules running long after
            # the others finished.
            shard_count = min(len(bytecode_items), pyc_workers * 8)
            stems = pyc_source_mod.assign_output_stems(bytecode_items)
            sharded_items = [
                dict(item, output_stem=stem)
                if isinstance(item, dict) else item
                for item, stem in zip(bytecode_items, stems)]
            pyc_spec["tasks"] = [
                ("pyc_source", chunk, str(out_dir / "bytecode_source"))
                for chunk in _chunks(sharded_items, shard_count)
            ]
            pyc_spec["merge"] = _merge_pyc_results
        specs.append(pyc_spec)
    else:
        progress.stage(5, "Decompiling bytecode to source (py-cdec)")
        progress.note("no bytecode entries or pyc_source unavailable; "
                      "skipping")
        progress.stage_done(5)
    if bodies_mod is not None and attribution is not None:
        bodies_spec = {
            "index": 9, "name": "bodies",
            "label": "Recovering function bodies",
            "tasks": [("bodies", None, bodies_jobs)],
            "default": None,
        }
        modules_map = attribution.get("modules") \
            if isinstance(attribution, dict) else None
        flat_functions = []
        if isinstance(modules_map, dict):
            for module_name, info in modules_map.items():
                if isinstance(info, dict):
                    for func in info.get("functions") or []:
                        if isinstance(func, dict):
                            flat_functions.append((module_name, func))
        # Shard body recovery by attributed functions across cores.
        # Every shard still receives *all* modules (with empty
        # function lists outside its slice) so constants registration
        # inside bodies sees exactly what the sequential call sees;
        # only the recovered slice differs, and merging is in order.
        # Skipped when bodies accepts jobs itself, when there is too
        # little work, or above bodies' own 512-function cap (whose
        # truncation semantics a shard merge must not reinvent).
        if jobs > 1 and not bodies_jobs \
                and 16 <= len(flat_functions) <= 512:
            weights = [max(int(func.get("impl_size") or 0), 1024)
                       for _name, func in flat_functions]
            shard_count = jobs if not (
                pyc_source_mod is not None and bytecode_items) \
                else max(1, jobs - 1)
            slices = _weighted_chunks(flat_functions, weights,
                                      shard_count)
            if len(slices) > 1:
                tasks, shard_keys = [], []
                for slice_ in slices:
                    shard_modules = {}
                    for module_name, info in modules_map.items():
                        shard_modules[module_name] = dict(
                            info, functions=[
                                func for name, func in slice_
                                if name == module_name])
                    shard_attribution = dict(
                        attribution, modules=shard_modules)
                    tasks.append(("bodies", shard_attribution, {}))
                    shard_keys.append([
                        (str(name),
                         str(func.get("qualname")
                             or func.get("name") or "?"))
                        for name, func in slice_])
                bodies_spec["tasks"] = tasks
                bodies_spec["merge"] = (
                    lambda shards, keys=shard_keys:
                    _merge_bodies_results(shards, keys))
        specs.append(bodies_spec)
    else:
        progress.stage(9, "Recovering function bodies")
        progress.note("bodies module or attribution unavailable; skipping")
        progress.stage_done(9)
    group = run_group(specs, context={
        "data": analysis_data, "fmt": analysis_fmt,
        "path": str(analysis_path), "sections": sections,
        "native_info": native_info, "attribution": attribution})
    bytecode_source = group.get("bytecode_source")
    if isinstance(bytecode_source, dict):
        # Keep the report bounded: counts + failures, not every file.
        summary = {k: v for k, v in bytecode_source.items()
                   if k != "files"}
        summary["files"] = len(bytecode_source.get("files") or [])
        result["bytecode_source"] = _jsonable(summary)
        progress.note(
            "bytecode source: extracted=%s converted=%s "
            "compiled_ok=%s failed=%s"
            % (bytecode_source.get("extracted"),
               bytecode_source.get("converted"),
               bytecode_source.get("compiled_ok"),
               len(bytecode_source.get("failed") or [])))
    bodies_result = group.get("bodies")
    if isinstance(bodies_result, dict):
        bodies_map = bodies_result.get("bodies") or {}
        complete = sum(1 for b in bodies_map.values()
                       if isinstance(b, dict) and b.get("recovered"))
        partial = sum(1 for b in bodies_map.values()
                      if isinstance(b, dict) and b.get("lines")
                      and not b.get("recovered"))
        result["bodies"] = {
            "available": bodies_result.get("available"),
            "reason": bodies_result.get("reason"),
            "total": len(bodies_map),
            "recovered": complete,
            "partial": partial,
            "unknowns": _jsonable(bodies_result.get("unknowns") or []),
            "per_function": {
                "%s:%s" % key: {
                    "recovered": bool(b.get("recovered")),
                    "confidence": b.get("confidence"),
                    "unknowns": _jsonable(b.get("unknowns") or []),
                }
                for key, b in bodies_map.items()
                if isinstance(key, tuple) and isinstance(b, dict)
            },
        }
        progress.note("bodies: complete=%d partial=%d total=%d"
                      % (complete, partial, len(bodies_map)))

    # -- 10. reconstruct ---------------------------------------------------
    reconstruct_mod = _load_module("reconstruct", errors)
    modules = {}
    reconstruct_stats = {}
    if reconstruct_mod is not None:
        reconstructed = run_stage(
            10, "reconstruct", "Reconstructing Python modules",
            lambda: reconstruct_mod.reconstruct_modules(
                sections, native_info=native_info, lifted=lifted,
                bodies=bodies_result,
                **_jobs_kwargs(reconstruct_mod.reconstruct_modules, jobs)
            ),
            default=None,
        )
        if isinstance(reconstructed, dict):
            modules = reconstructed.get("modules") or {}
            reconstruct_stats = reconstructed.get("stats") or {}
        result["reconstruct_stats"] = _jsonable(reconstruct_stats)
    else:
        progress.stage(10, "Reconstructing Python modules")
        progress.note("reconstruct module unavailable; skipping")
        progress.stage_done(10)

    if isinstance(modules, dict) and modules:
        try:
            result["module_files"] = _write_modules(modules, out_dir,
                                                    jobs=jobs)
        except OSError as exc:
            errors.append(
                {"stage": "reconstruct", "error": "writing modules failed: %s" % exc}
            )
    result["modules"] = sorted(str(name) for name in modules) if isinstance(
        modules, dict
    ) else []
    progress.note("modules reconstructed: %d" % len(result["module_files"]))

    python_functions = 0
    if isinstance(reconstruct_stats, dict):
        for mod_stats in reconstruct_stats.values():
            if isinstance(mod_stats, dict) and isinstance(
                    mod_stats.get("functions"), int):
                python_functions += mod_stats["functions"]
    result["stats"] = {
        "modules": len(result["module_files"]),
        # Recovered Python functions, not native subroutines; the
        # native count is reported separately so the summary cannot
        # be read as claiming hundreds of recovered Python functions.
        "functions": python_functions,
        "native_functions": _count_functions(native_info),
        "lifted_functions": _count_functions(lifted),
        "constants": constants_count,
        "bytecode": len(bytecode_items) if isinstance(bytecode_items, list) else 0,
        "attributed": (result.get("attribution") or {}).get("attributed", 0),
        "bodies_recovered": (result.get("bodies") or {}).get("recovered", 0),
        "bodies_partial": (result.get("bodies") or {}).get("partial", 0),
        "bytecode_source_compiled": (
            result.get("bytecode_source") or {}).get("compiled_ok", 0),
    }

    # -- 11. reports --------------------------------------------------------
    # Reports get a deterministic copy: stage timings (and any other
    # run-dependent values) stay in the returned result only, so the
    # written files are byte-identical for any job count / run speed.
    stage_records.sort(key=lambda record: record.get("_index", 0))
    report_result = dict(result)
    report_result["stages"] = [
        {"stage": record["stage"], "status": record["status"]}
        for record in stage_records
    ]
    report_mod = _load_module("report", errors)
    reports = None
    if report_mod is not None:
        reports = run_stage(
            11, "report", "Writing reports",
            lambda: report_mod.write_reports(str(out_dir), report_result),
            default=None,
        )
    else:
        progress.stage(11, "Writing reports")
        progress.note("report module unavailable; writing fallback reports")
        progress.stage_done(11)
    if not isinstance(reports, dict) or not reports:
        try:
            reports = _fallback_reports(out_dir, report_result)
        except OSError as exc:
            errors.append(
                {"stage": "report", "error": "writing reports failed: %s" % exc}
            )
            reports = {}
    result["reports"] = {
        str(k): str(v) for k, v in reports.items() if v
    }

    stage_records.sort(key=lambda record: record.get("_index", 0))
    for record in stage_records:
        record.pop("_index", None)

    progress.done()
    return result
