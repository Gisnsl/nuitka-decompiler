#!/usr/bin/env python3
"""Final, repeatable measurement for a nuitka-decompiler round.

One command the coordinator re-runs at merge time; it summarises, with
a timestamp on every layer (parallel agents may be editing ``src``
while a round is in flight, so a number without its time is not a
baseline):

  1. full test suite   -- ``python3 -m unittest discover -s tests -v``
                          parsed for ran / passed / skipped /
                          expected failures / failures, by name;
  2. py_cdec corpus    -- the ``py_cdec expanded:`` line the suite
                          prints (converted / compiles / behav /
                          crash-hang-oom) plus its named behav
                          failures, and the test_features result;
  3. equivalence etc.  -- ``tools/measure.py`` on the built fixtures:
                          strings (source + report), structure_detail,
                          constants, bodies, behaviour files and
                          scenarios, each with its denominator;
  4. per architecture  -- the measure ``by_arch`` rollup, the
                          test_arch outcome from the suite log, and
                          an inventory of ``fixtures/build/cross``
                          when those samples exist.

A layer that cannot run (fixtures not built, measure missing) says so
with its reason instead of counting as 0 or as a pass.  Exit status
is non-zero only for unnamed failures: a failing/erroring test, or a
measure layer that crashed.  Skips and expected failures are named in
the summary and do not fail the run.

Usage:
    python3 tools/final_measure.py
    python3 tools/final_measure.py --skip-tests      # measure only
    python3 tools/final_measure.py --skip-measure    # tests only
    python3 tools/final_measure.py --json PATH --log-dir DIR

Defaults: JSON summary to docs/reports/measure-final-summary.json,
raw logs + measure JSON + recovered output under
docs/reports/final-measure-logs/<timestamp>/ (printed; delete after
reading -- recovered output is ~0.5 GB, which is why it does not go
to /tmp: a 512 MB tmpfs fills mid-measure and the run dies unnamed,
measured 2026-12-21).  Nothing is written into fixtures/ or src/.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def stamp() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime())


def run(cmd, log_path: Path, timeout: int) -> dict:
    """Run *cmd* in ROOT, tee output to *log_path*, return timing/exit."""
    started = stamp()
    t0 = time.time()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    try:
        proc = subprocess.run(cmd, cwd=ROOT, env=env, timeout=timeout,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True)
        out, code = proc.stdout, proc.returncode
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"")
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        out += "\n[final_measure] TIMEOUT after %ds\n" % timeout
        code = -1
    log_path.write_text(out, encoding="utf-8")
    return {"command": " ".join(cmd), "started": started,
            "finished": stamp(), "seconds": round(time.time() - t0, 1),
            "exit": code, "log": str(log_path), "_out": out}


# ---------------------------------------------------------------- tests

_RESULT_RE = re.compile(
    r"^(test_\w+) \(((test_\w+)\.[\w.]+)\)"
    r"(?: \([^)]*\))? \.\.\. (.*)$")
_BARE_RESULTS = ("ok", "expected failure", "FAIL", "ERROR",
                 "unexpected success")


def _known_result(result: str) -> bool:
    return result in _BARE_RESULTS or result.startswith("skipped")


def parse_suite(out: str) -> dict:
    """Parse ``unittest -v`` output.

    Handles the shapes that break naive line parsing: a test whose
    docstring first line is printed between the name line and the
    result, SyntaxWarnings interleaved between the name and a bare
    result line, and subTest lines indented under their parent.
    """
    per_file: dict = {}
    skipped, expected, failures, subtest_results = [], [], [], []
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line[:1] in (" ", "\t"):
            # Indented subTest result under its parent: unittest's
            # verdict counts these in skipped=, but they are not
            # separate tests, so keep them apart from the per-file
            # test counts (whose sum must equal "Ran N").
            m = _RESULT_RE.match(line.strip())
            if m:
                subtest_results.append("%s %s" % (m.group(2),
                                                  m.group(4)))
            continue
        m = _RESULT_RE.match(line.strip())
        if m and not _known_result(m.group(4).strip()):
            # warnings printed after "..." push the bare result to a
            # later line, before the next test starts
            found = None
            for nxt in lines[i + 1:i + 2000]:
                if re.match(r"^test_\w+ \(", nxt):
                    break
                if nxt.strip() in _BARE_RESULTS:
                    found = nxt.strip()
                    break
            if found is None:
                continue
            m = _RESULT_RE.match("%s (%s) ... %s"
                                 % (m.group(1), m.group(2), found))
        if not m:
            # name line, result on the next line after the docstring
            m2 = re.match(r"^(test_\w+) \((test_\w+)\.[\w.]+\)$", line.strip())
            if m2 and i + 1 < len(lines):
                tail = lines[i + 1].rsplit(" ... ", 1)
                if len(tail) == 2:
                    m = _RESULT_RE.match(
                        "%s (%s.X) ... %s" % (m2.group(1), m2.group(2),
                                               tail[1]))
            if not m:
                # parent whose only output is indented subTest lines
                m3 = re.match(r"^(test_\w+) \((test_\w+)\.[\w.]+\) \.\.\. ?$",
                              line.strip())
                if m3:
                    m = _RESULT_RE.match("%s (%s.X) ... ok"
                                         % (m3.group(1), m3.group(2)))
            if not m:
                continue
        full, module = m.group(2), m.group(3)
        result = m.group(4).strip()
        bucket = per_file.setdefault(
            module, {"ok": 0, "skipped": 0, "expected_failure": 0,
                     "failed": 0})
        if result == "ok":
            bucket["ok"] += 1
        elif result.startswith("skipped"):
            bucket["skipped"] += 1
            skipped.append("%s %s" % (full, result))
        elif result == "expected failure":
            bucket["expected_failure"] += 1
            expected.append(full)
        elif result in ("FAIL", "ERROR", "unexpected success"):
            bucket["failed"] += 1
            failures.append("%s (%s)" % (full, result))
    ran = re.search(r"^Ran (\d+) tests in ([\d.]+)s", out, re.M)
    verdict = re.search(r"^(OK|FAILED)(?: \((.*)\))?$", out, re.M)
    corpus = None
    cm = re.search(
        r"py_cdec expanded: generator=(\S+) \(([^)]*)\) hosts=\[(.*?)\] "
        r"total=(\d+) converted=(\d+) compiles=(\d+) behav=(\d+) "
        r"crash/hang/oom=(\d+)\nbehav failures \([^)]*\): (.*)", out)
    if cm:
        corpus = {"generator": cm.group(1), "generator_version": cm.group(2),
                  "hosts": cm.group(3), "total": int(cm.group(4)),
                  "converted": int(cm.group(5)),
                  "compiles": int(cm.group(6)), "behav": int(cm.group(7)),
                  "crash_hang_oom": int(cm.group(8)),
                  "behav_failures": [s.strip() for s in
                                     cm.group(9).split(",") if s.strip()]}
    return {"ran": int(ran.group(1)) if ran else None,
            "suite_seconds": float(ran.group(2)) if ran else None,
            "verdict": verdict.group(0) if verdict else None,
            "per_file": dict(sorted(per_file.items())),
            "skipped": skipped, "subtest_results": subtest_results,
            "expected_failures": expected,
            "failures": failures, "py_cdec_corpus": corpus}


# -------------------------------------------------------------- measure

def summarise_measure(data: dict) -> dict:
    s = data.get("summary", {})
    samples = data.get("samples", [])
    behavior_ok = [x["name"] + "/" + x["mode"] for x in samples
                   if x.get("layers", {}).get("behavior", {})
                   .get("status") == "ok"]
    behavior_bad = {}
    for x in samples:
        layer = x.get("layers", {}).get("behavior", {})
        if layer.get("status") not in ("ok", None):
            behavior_bad[x["name"] + "/" + x["mode"]] = (
                layer.get("first_difference") or layer.get("detail")
                or layer.get("status"))
    return {
        "samples": len(samples),
        "built": sum(1 for x in samples if x.get("exists")),
        "strings": s.get("strings_totals"),
        "strings_by_script": s.get("strings_by_script"),
        "structure_detail": s.get("structure_detail"),
        "constants": s.get("constants_totals"),
        "constants_by_script": s.get("constants_by_script"),
        "bodies": s.get("bodies_totals"),
        "behavior_files_ok": behavior_ok,
        "behavior_files_total": len(samples),
        "behavior_scenarios": s.get("behavior_scenarios"),
        "behavior_failures_named": behavior_bad,
        "by_arch": s.get("by_arch"),
        "by_mode": s.get("by_mode"),
        "layers": {k: s[k] for k in
                   ("detection", "onefile", "constants", "strings",
                    "structure", "attribution", "bodies", "py_compile",
                    "behavior") if k in s},
    }


def cross_inventory() -> dict:
    cross = ROOT / "fixtures" / "build" / "cross"
    if not cross.is_dir():
        return {"present": False,
                "reason": "fixtures/build/cross not built in this tree"}
    files = sorted(p.name + ("/" if p.is_dir() else "")
                   for p in cross.iterdir())
    return {"present": True, "files": files, "count": len(files)}


# ----------------------------------------------------------------- main

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--skip-tests", action="store_true")
    parser.add_argument("--skip-measure", action="store_true")
    parser.add_argument("--test-timeout", type=int, default=1800)
    parser.add_argument("--measure-timeout", type=int, default=1800)
    parser.add_argument("--sample", action="append", metavar="NAME",
                        help="forwarded to tools/measure.py (repeatable)")
    parser.add_argument("--json", type=Path,
                        default=ROOT / "docs" / "reports"
                        / "measure-final-summary.json")
    parser.add_argument("--log-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    log_dir = args.log_dir or (
        ROOT / "docs" / "reports" / "final-measure-logs"
        / time.strftime("%Y%m%d-%H%M%S"))
    log_dir.mkdir(parents=True, exist_ok=True)
    summary = {"tool": "tools/final_measure.py", "started": stamp(),
               "python": sys.version.split()[0], "root": str(ROOT),
               "log_dir": str(log_dir)}
    unnamed_failure = False

    if not args.skip_tests:
        run_info = run([sys.executable, "-m", "unittest", "discover",
                        "-s", "tests", "-v"],
                       log_dir / "unittest.log", args.test_timeout)
        out = run_info.pop("_out")
        summary["tests"] = {**run_info, **parse_suite(out)}
        if run_info["exit"] != 0 or summary["tests"]["failures"]:
            unnamed_failure = True
    else:
        summary["tests"] = {"skipped_by_flag": True}

    if not args.skip_measure:
        measure_json = log_dir / "measure.json"
        measure_cmd = [sys.executable, "tools/measure.py",
                       "--out", str(log_dir / "measure-out"),
                       "--json", str(measure_json)]
        for sample in args.sample or []:
            measure_cmd += ["--sample", sample]
        run_info = run(measure_cmd,
                       log_dir / "measure.log", args.measure_timeout)
        run_info.pop("_out")
        entry = dict(run_info)
        if measure_json.is_file():
            entry.update(summarise_measure(
                json.loads(measure_json.read_text(encoding="utf-8"))))
            if entry.get("built", 0) == 0:
                entry["note"] = ("no built fixtures in this tree; "
                                 "layers report skipped, not 0/pass")
        else:
            entry["error"] = "measure.py produced no JSON; see log"
            unnamed_failure = True
        summary["measure"] = entry
    else:
        summary["measure"] = {"skipped_by_flag": True}

    summary["cross_fixtures"] = cross_inventory()
    summary["finished"] = stamp()

    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(summary, ensure_ascii=False,
                                    indent=1), encoding="utf-8")

    t = summary.get("tests", {})
    if "ran" in t:
        print("tests    %s  ran=%s verdict=%s skipped=%d "
              "expected_failures=%d failures=%d"
              % (t["started"], t["ran"], t["verdict"], len(t["skipped"]),
                 len(t["expected_failures"]), len(t["failures"])))
        corpus = t.get("py_cdec_corpus")
        if corpus:
            print("py_cdec  total=%(total)d converted=%(converted)d "
                  "compiles=%(compiles)d behav=%(behav)d "
                  "crash/hang/oom=%(crash_hang_oom)d failures=%s"
                  % (corpus, ", ".join(corpus["behav_failures"])))
    m = summary.get("measure", {})
    if "strings" in m:
        st, sd = m["strings"] or {}, m["structure_detail"] or {}
        print("measure  %s  built=%s/%s strings report=%s/%s source=%s/%s "
              "structure=%s/%s (%.2f%%) behavior=%d/%d files, "
              "scenarios=%s"
              % (m["started"], m["built"], m["samples"],
                 st.get("found_in_report"), st.get("expected"),
                 st.get("found_in_source"), st.get("expected"),
                 sd.get("found"), sd.get("expected"),
                 100 * (sd.get("ratio") or 0),
                 len(m["behavior_files_ok"]), m["behavior_files_total"],
                 m["behavior_scenarios"]))
        print("by_arch  %s" % json.dumps(m["by_arch"],
                                         ensure_ascii=False))
    print("summary  %s" % args.json)
    print("logs     %s" % log_dir)
    return 1 if unnamed_failure else 0


if __name__ == "__main__":
    raise SystemExit(main())
