"""Write JSON + Markdown reports for a decompilation run.

Also writes the complete strings report (``strings.json`` /
``strings.md``, see :mod:`.strings`): every constants-blob string and
every extracted native string, with "in recovered source" and "in
strings report" coverage reported as two separate numbers.  The
analysed binary is taken from ``result["onefile"]["main_executable"]``
when present (onefile payload) else ``result["input"]``; a prebuilt
``result["strings"]`` report dict is used as-is when supplied.

The report is deliberately honest: confidence figures are labelled as
heuristics, unknowns are named individually, and nothing claims complete
or 100% recovery.  Input is read defensively — missing or differently
named fields degrade to "not recorded" rather than raising.

Standard library only.
"""

from __future__ import annotations

import dataclasses
import json
import os

__all__ = ["write_reports"]


def _get(mapping, *names, default=None):
    if not isinstance(mapping, dict):
        return default
    for name in names:
        if name in mapping and mapping[name] is not None:
            return mapping[name]
    return default


def _jsonable(value, depth: int = 0):
    """Convert arbitrary result data into JSON-serialisable data."""
    if depth > 14:
        return repr(value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return {"__bytes__": repr(value[:64]),
                "length": len(value),
                "truncated": len(value) > 64}
    if isinstance(value, os.PathLike):
        return os.fspath(value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _jsonable(dataclasses.asdict(value), depth + 1)
    if isinstance(value, dict):
        return {str(k): _jsonable(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v, depth + 1) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_jsonable(v, depth + 1) for v in value), key=repr)
    return repr(value)


def _fmt_confidence(value) -> str:
    if isinstance(value, (int, float)):
        return f"{value:.2f} ({value * 100:.0f}%, heuristic)"
    return "not recorded"


def _md_table(headers, rows) -> list[str]:
    def cell(v) -> str:
        return str(v).replace("|", "\\|").replace("\n", " ")

    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(cell(c) for c in row) + " |")
    return lines


def _render_markdown(result: dict) -> str:
    version = _get(result, "version", "tool_version", default="not recorded")
    input_path = _get(result, "input", "input_path", "path",
                      default="not recorded")
    fmt = _get(result, "format", "format_info", "binary_format", default={})
    onefile = _get(result, "onefile", "onefile_info", default=None)
    constants = _get(result, "constants", "constants_stats",
                     "constant_stats", default={})
    modules = _get(result, "modules", "modules_stats", "module_stats",
                   default={})
    bytecode = _get(result, "bytecode_files", "bytecode", default=[]) or []
    unknowns = _get(result, "unknowns", default=[]) or []
    errors = _get(result, "errors", default=[]) or []
    timings = _get(result, "timings", "timing", default={}) or {}

    lines: list[str] = []
    lines.append("# Decompilation report")
    lines.append("")
    lines.append(f"- Tool version: `{version}`")
    lines.append(f"- Input: `{input_path}`")
    lines.append("")
    lines.append("> Recovered source is a reconstruction, not the original "
                 "code. Confidence figures are heuristics; recovery is "
                 "**not** claimed to be complete or 100%. Every known gap "
                 "is named under *Unknowns* below.")
    lines.append("")

    # --- format -----------------------------------------------------------
    lines.append("## Input format")
    lines.append("")
    if isinstance(fmt, dict) and fmt:
        rows = [[k, v] for k, v in fmt.items()
                if not isinstance(v, (dict, list))]
        nested = {k: v for k, v in fmt.items()
                  if isinstance(v, (dict, list))}
        if rows:
            lines.extend(_md_table(["Field", "Value"], rows))
            lines.append("")
        for key, value in nested.items():
            lines.append(f"- {key}: `{json.dumps(_jsonable(value), ensure_ascii=False)}`")
        if nested:
            lines.append("")
    elif fmt:
        lines.append(f"- {fmt}")
        lines.append("")
    else:
        lines.append("- Not recorded.")
        lines.append("")

    # --- onefile ----------------------------------------------------------
    lines.append("## Onefile")
    lines.append("")
    if isinstance(onefile, dict) and onefile:
        for key, value in onefile.items():
            if isinstance(value, (dict, list)):
                value = json.dumps(_jsonable(value), ensure_ascii=False)
            lines.append(f"- {key}: {value}")
    elif onefile is None:
        lines.append("- Not recorded (input may not be a onefile build).")
    else:
        lines.append(f"- Detected: {onefile}")
    lines.append("")

    # --- constants --------------------------------------------------------
    lines.append("## Constants")
    lines.append("")
    if isinstance(constants, dict) and constants:
        rows = []
        for key, value in constants.items():
            if isinstance(value, (dict, list)):
                value = json.dumps(_jsonable(value), ensure_ascii=False)
            rows.append([key, value])
        lines.extend(_md_table(["Metric", "Value"], rows))
    elif constants:
        lines.append(f"- {constants}")
    else:
        lines.append("- Not recorded.")
    lines.append("")

    # --- strings ----------------------------------------------------------
    strings_summary = _get(result, "strings_summary", default=None)
    lines.append("## Strings")
    lines.append("")
    if isinstance(strings_summary, dict) \
            and strings_summary.get("status") == "ok":
        lines.append("- Complete inventory: `strings.json` / "
                     "`strings.md` (every blob string and extracted "
                     "native string; denominators defined there).")
        lines.append("- Blob unique strings: %s (length >= 2: %s); "
                     "unique bytes values: %s"
                     % (strings_summary.get("blob_unique_str"),
                        strings_summary.get("blob_unique_str_len_ge_2"),
                        strings_summary.get("blob_unique_bytes")))
        in_report = strings_summary.get("blob_in_strings_report") or {}
        lines.append("- Blob strings in strings report: %s/%s"
                     % (in_report.get("found"), in_report.get("total")))
        coverage = strings_summary.get("blob_in_recovered_source")
        if coverage is None:
            lines.append("- Blob strings in recovered source: "
                         "not measured (no recovered source)")
        else:
            lines.append("- Blob strings in recovered source: %s/%s "
                         "(missing named in strings.json)"
                         % (coverage.get("found"), coverage.get("total")))
            for script, bucket in sorted(
                    (coverage.get("by_script") or {}).items()):
                lines.append("  - %s: %s/%s" % (script,
                                                bucket.get("found"),
                                                bucket.get("total")))
        lines.append("- Native unique strings: %s by encoding %s, "
                     "by script %s"
                     % (strings_summary.get("native_unique"),
                        strings_summary.get("native_by_encoding"),
                        strings_summary.get("native_by_script")))
    elif isinstance(strings_summary, dict):
        lines.append("- Strings report %s: %s"
                     % (strings_summary.get("status"),
                        strings_summary.get("error", "not recorded")))
    else:
        lines.append("- Not recorded.")
    lines.append("")

    # --- modules ----------------------------------------------------------
    lines.append("## Modules")
    lines.append("")
    module_unknowns: list[str] = []
    if isinstance(modules, dict) and modules:
        rows = []
        for name, st in modules.items():
            if isinstance(st, dict):
                rows.append([
                    name,
                    st.get("functions", "?"),
                    st.get("classes", "?"),
                    st.get("constants", "?"),
                    _fmt_confidence(st.get("confidence")),
                    len(st.get("unknowns") or []),
                ])
                for unk in st.get("unknowns") or []:
                    module_unknowns.append(f"`{name}`: {unk}")
            else:
                # e.g. module name -> source string; stats not supplied.
                rows.append([name, "?", "?", "?", "not recorded", "?"])
        lines.extend(_md_table(
            ["Module", "Functions", "Classes", "Constants",
             "Confidence", "Unknowns"], rows))
    else:
        lines.append("- No modules reconstructed.")
    lines.append("")

    # --- bytecode files ---------------------------------------------------
    lines.append("## Bytecode files")
    lines.append("")
    if bytecode:
        for entry in bytecode:
            if isinstance(entry, dict):
                desc = ", ".join(f"{k}={v}" for k, v in entry.items())
                lines.append(f"- {desc}")
            else:
                lines.append(f"- `{entry}`")
    else:
        lines.append("- None found / not recorded.")
    lines.append("")

    # --- attribution / bodies / bytecode source ---------------------------
    attribution = _get(result, "attribution", default=None)
    bodies = _get(result, "bodies", default=None)
    bytecode_source = _get(result, "bytecode_source", default=None)
    lines.append("## Attribution and function bodies")
    lines.append("")
    if isinstance(attribution, dict):
        lines.append(f"- Attributed native functions: "
                     f"{attribution.get('attributed', 'not recorded')}")
        for unk in attribution.get("unknowns") or []:
            lines.append(f"- attribution unknown: {unk}")
    else:
        lines.append("- Attribution: not recorded.")
    if isinstance(bodies, dict):
        lines.append(f"- Bodies: {bodies.get('recovered', 0)} complete, "
                     f"{bodies.get('partial', 0)} partial, "
                     f"{bodies.get('total', 0)} total")
        per_function = bodies.get("per_function") or {}
        if isinstance(per_function, dict) and per_function:
            rows = [[name, b.get("recovered"), b.get("confidence"),
                     "; ".join(str(u) for u in (b.get("unknowns") or [])[:3])]
                    for name, b in per_function.items()
                    if isinstance(b, dict)]
            lines.extend(_md_table(
                ["Function", "Complete", "Confidence", "Unknowns (first 3)"],
                rows))
    else:
        lines.append("- Bodies: not recorded.")
    lines.append("")
    lines.append("## Bytecode source (py-cdec)")
    lines.append("")
    if isinstance(bytecode_source, dict):
        lines.append(f"- Extracted .pyc: {bytecode_source.get('extracted')}, "
                     f"converted to .py: {bytecode_source.get('converted')}, "
                     f"compiled ok: {bytecode_source.get('compiled_ok')}, "
                     f"failed: {len(bytecode_source.get('failed') or [])}")
    else:
        lines.append("- Not recorded (no embedded bytecode).")
    lines.append("")

    # --- unknowns ---------------------------------------------------------
    lines.append("## Unknowns (named gaps)")
    lines.append("")
    all_unknowns = [str(u) for u in unknowns] + module_unknowns
    if all_unknowns:
        for unk in all_unknowns:
            lines.append(f"- {unk}")
    else:
        lines.append("- None recorded. (Absence of recorded unknowns is "
                     "not proof of complete recovery.)")
    lines.append("")

    # --- errors -----------------------------------------------------------
    lines.append("## Errors")
    lines.append("")
    if errors:
        for err in errors:
            lines.append(f"- {err}")
    else:
        lines.append("- None recorded.")
    lines.append("")

    # --- timings ----------------------------------------------------------
    lines.append("## Timings")
    lines.append("")
    if isinstance(timings, dict) and timings:
        rows = []
        for key, value in timings.items():
            if isinstance(value, (int, float)):
                value = f"{value:.3f} s"
            rows.append([key, value])
        lines.extend(_md_table(["Stage", "Duration"], rows))
    else:
        lines.append("- Not recorded.")
    lines.append("")

    lines.append("## Limits")
    lines.append("")
    lines.append("- Function bodies are recovered from attributed native "
                 "code where measured; partial bodies are labelled and "
                 "unknown constructs raise explicitly "
                 "(`__nuitka_unknown__` / `NotImplementedError`).")
    lines.append("- Embedded `.bytecode` is decompiled to `.py` with the "
                 "vendored py-cdec (MIT, (c) Ahmed Al-Hrani); files whose "
                 "recovered source does not compile are named in the "
                 "JSON report with their syntax error, never hidden.")
    lines.append("- Constant variable names, imports and docstrings may be "
                 "labelled heuristic candidates, not proven facts.")
    lines.append("- Confidence is a heuristic score for triage, not a "
                 "measured equivalence with the original program.")
    lines.append("")
    return "\n".join(lines)



_MAX_STRINGS_BINARY_BYTES = 512 * 1024 * 1024


def _strings_report_for(out_dir, result):
    """Build (or reuse) the strings report; never raises.

    Returns ``(summary, paths)`` where summary is the bounded dict
    embedded in report.json/report.md and paths maps
    ``strings_json``/``strings_md`` to written files (empty on failure,
    with the failure named in the summary).
    """
    try:
        from . import strings as strings_mod
    except Exception as exc:  # pragma: no cover - import guard
        return {"status": "unavailable",
                "error": "strings module unavailable: %s" % exc}, {}
    try:
        prebuilt = result.get("strings")
        if isinstance(prebuilt, dict) and "blob" in prebuilt \
                and "native" in prebuilt:
            report = prebuilt
        else:
            onefile = result.get("onefile")
            binary_path = None
            if isinstance(onefile, dict):
                binary_path = onefile.get("main_executable")
            if not binary_path:
                binary_path = _get(result, "input", "input_path", "path")
            data = None
            if binary_path and os.path.isfile(os.fspath(binary_path)):
                if os.path.getsize(os.fspath(binary_path)) \
                        <= _MAX_STRINGS_BINARY_BYTES:
                    with open(os.fspath(binary_path), "rb") as fh:
                        data = fh.read()
            recovered_texts = []
            seen_paths = set()
            candidates = []
            for entry in result.get("module_files") or []:
                candidates.append(os.fspath(entry))
            try:
                candidates.extend(
                    os.path.join(out_dir, name)
                    for name in sorted(os.listdir(out_dir))
                    if name.endswith(".py"))
            except OSError:
                pass
            for path in candidates:
                if path in seen_paths or not os.path.isfile(path):
                    continue
                seen_paths.add(path)
                try:
                    with open(path, encoding="utf-8",
                              errors="replace") as fh:
                        recovered_texts.append(fh.read())
                except OSError:
                    continue
            report = strings_mod.build_strings_report(
                data=data,
                recovered_texts=recovered_texts or None)
        paths = strings_mod.write_strings_report(out_dir, report)
        blob = report.get("blob") or {}
        native = report.get("native") or {}
        coverage = blob.get("in_recovered_source")
        summary = {
            "status": "ok",
            "files": {k: os.path.basename(v) for k, v in paths.items()},
            "blob_found": report.get("blob_found"),
            "blob_unique_str": blob.get("unique_str"),
            "blob_unique_str_len_ge_2": blob.get("unique_str_len_ge_2"),
            "blob_unique_bytes": blob.get("unique_bytes"),
            "blob_by_script": blob.get("by_script"),
            "blob_in_strings_report": blob.get("in_strings_report"),
            "blob_in_recovered_source": (
                None if coverage is None else {
                    "found": coverage.get("found"),
                    "total": coverage.get("total"),
                    "by_script": {
                        k: {"found": v.get("found"),
                            "total": v.get("total")}
                        for k, v in (coverage.get("by_script")
                                     or {}).items()},
                    "missing_count": len(coverage.get("missing") or []),
                }),
            "native_unique": native.get("unique"),
            "native_by_encoding": native.get("by_encoding"),
            "native_by_script": native.get("by_script"),
            "native_truncated": native.get("truncated"),
            "errors": report.get("errors") or [],
        }
        return summary, paths
    except Exception as exc:
        return {"status": "failed",
                "error": "%s: %s" % (type(exc).__name__, exc)}, {}


def write_reports(out_dir, result: dict) -> dict:
    """Write ``report.json`` and ``report.md`` into ``out_dir``.

    Returns ``{"json": path, "md": path, "strings_json": path,
    "strings_md": path}`` (paths as strings; strings entries absent
    only if the strings report failed, named in the summary).
    """
    result = dict(result) if isinstance(result, dict) \
        else {"result": result}
    out_dir = os.fspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)

    strings_summary, strings_paths = _strings_report_for(out_dir, result)
    result["strings_summary"] = strings_summary
    if isinstance(result.get("strings"), dict) \
            and "blob" in result["strings"]:
        # The full inventory lives in strings.json; keep report.json
        # bounded to the summary.
        result["strings"] = {"status": "see strings.json/strings.md"}

    json_path = os.path.join(out_dir, "report.json")
    md_path = os.path.join(out_dir, "report.md")

    payload = _jsonable(result)
    payload.setdefault("_note",
                       "Recovered output is a reconstruction; confidence "
                       "values are heuristics and recovery is not claimed "
                       "to be complete.")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=False)
        fh.write("\n")

    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(_render_markdown(result))

    paths = {"json": json_path, "md": md_path}
    paths.update(strings_paths)
    return paths
