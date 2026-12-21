#!/usr/bin/env python3
"""Build Nuitka fixtures (module / standalone / onefile) from fixtures/src.

Uses the project venv interpreter (.venv-fixtures/bin/python) which carries
Nuitka, so the compiler version is pinned by that venv, not by PATH.

Each (source, mode) pair is built as an independent job with its own
timeout and a named success/failure line; one failure never aborts the
rest.  A JSON summary is written next to the builds.

Usage:
    python3 tools/build_fixtures.py [--source sample_app] [--mode module]
                                    [--timeout 900] [--jobs 1]
    python3 tools/build_fixtures.py --all        # every source x every mode

Layout produced:
    fixtures/build/module/<name>*.so            (--module)
    fixtures/build/standalone/<name>.dist/<name>.bin
    fixtures/build/onefile/<name>.bin
    fixtures/build/build-fixtures-report.json
    fixtures/build/<mode>-<name>.log            (full compiler output)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "fixtures" / "src"
BUILD_DIR = ROOT / "fixtures" / "build"
VENV_PYTHON = ROOT / ".venv-fixtures" / "bin" / "python"
MODES = ("module", "standalone", "onefile")
DEFAULT_TIMEOUT = 900  # seconds per job; onefile compression is the slow one


def nuitka_command(python: Path, source: Path, mode: str, out_dir: Path) -> list[str]:
    cmd = [str(python), "-m", "nuitka", f"--output-dir={out_dir}"]
    if mode == "module":
        cmd.append("--module")
    elif mode == "standalone":
        cmd.append("--standalone")
    elif mode == "onefile":
        cmd.append("--onefile")
    else:  # pragma: no cover - guarded by argparse choices
        raise ValueError(f"unknown mode: {mode}")
    cmd.append(str(source))
    return cmd


def expected_artifact(mode: str, name: str) -> Path | None:
    """Best-known artifact path; module mode has a platform-tagged suffix."""
    if mode == "standalone":
        return BUILD_DIR / "standalone" / f"{name}.dist" / f"{name}.bin"
    if mode == "onefile":
        return BUILD_DIR / "onefile" / f"{name}.bin"
    return None  # module: glob below


def find_artifact(mode: str, name: str) -> Path | None:
    exact = expected_artifact(mode, name)
    if exact is not None:
        return exact if exact.is_file() else None
    candidates = sorted((BUILD_DIR / "module").glob(f"{name}*.so")) + sorted(
        (BUILD_DIR / "module").glob(f"{name}*.pyd")
    )
    return candidates[0] if candidates else None


def build_one(python: Path, source: Path, mode: str, timeout: int) -> dict:
    name = source.stem
    out_dir = BUILD_DIR / mode
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = BUILD_DIR / f"{mode}-{name}.log"
    cmd = nuitka_command(python, source, mode, out_dir)
    job = {
        "source": str(source.relative_to(ROOT)),
        "mode": mode,
        "command": cmd,
        "log": str(log_path.relative_to(ROOT)),
        "status": "not-run",
        "returncode": None,
        "seconds": None,
        "artifact": None,
        "artifact_bytes": None,
        "error": None,
    }
    print(f"[build] {name} ({mode}) ...", flush=True)
    started = time.monotonic()
    try:
        with log_path.open("w", encoding="utf-8", errors="replace") as log:
            log.write("$ " + " ".join(cmd) + "\n")
            log.flush()
            proc = subprocess.run(
                cmd,
                cwd=ROOT,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
        job["returncode"] = proc.returncode
    except subprocess.TimeoutExpired:
        job["status"] = "timeout"
        job["error"] = f"exceeded {timeout}s timeout; see {job['log']}"
    except OSError as exc:  # interpreter missing, permission, ...
        job["status"] = "spawn-failed"
        job["error"] = f"{type(exc).__name__}: {exc}"
    job["seconds"] = round(time.monotonic() - started, 1)

    if job["status"] == "not-run":
        artifact = find_artifact(mode, name)
        if job["returncode"] == 0 and artifact is not None:
            job["status"] = "ok"
            job["artifact"] = str(artifact.relative_to(ROOT))
            job["artifact_bytes"] = artifact.stat().st_size
        elif job["returncode"] == 0:
            job["status"] = "missing-artifact"
            job["error"] = f"compiler exited 0 but no artifact found; see {job['log']}"
        else:
            job["status"] = "failed"
            job["error"] = f"compiler exit {job['returncode']}; see {job['log']}"
    print(
        f"[{'ok' if job['status'] == 'ok' else 'FAIL'}] {name} ({mode}): "
        f"{job['status']} in {job['seconds']}s"
        + (f" -> {job['artifact']} ({job['artifact_bytes']} B)" if job["artifact"] else "")
        + (f" -- {job['error']}" if job["error"] else ""),
        flush=True,
    )
    return job


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--source",
        action="append",
        metavar="NAME",
        help="fixture stem under fixtures/src (repeatable); default: sample_app",
    )
    parser.add_argument(
        "--mode",
        action="append",
        choices=MODES,
        help="build mode (repeatable); default: all three",
    )
    parser.add_argument("--all", action="store_true", help="every fixtures/src/*.py x every mode")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="per-job seconds")
    parser.add_argument(
        "--python",
        type=Path,
        default=VENV_PYTHON,
        help="interpreter carrying Nuitka (default: .venv-fixtures/bin/python)",
    )
    args = parser.parse_args(argv)

    if not args.python.is_file():
        print(f"error: interpreter not found: {args.python}", file=sys.stderr)
        print("create it first, e.g.: python3 -m venv .venv-fixtures && "
              ".venv-fixtures/bin/pip install nuitka", file=sys.stderr)
        return 2

    if args.all:
        sources = sorted(SRC_DIR.glob("*.py"))
    else:
        names = args.source or ["sample_app"]
        sources = [SRC_DIR / f"{n}.py" for n in names]
    modes = args.mode or list(MODES)

    missing = [str(s) for s in sources if not s.is_file()]
    if missing:
        print(f"error: source(s) not found: {', '.join(missing)}", file=sys.stderr)
        return 2

    version = subprocess.run(
        [str(args.python), "-m", "nuitka", "--version"],
        capture_output=True, text=True, timeout=120, check=False,
    )
    nuitka_version = (version.stdout.strip().splitlines() or ["unknown"])[0]
    print(f"nuitka: {nuitka_version} via {args.python}")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    jobs = [build_one(args.python, src, mode, args.timeout) for src in sources for mode in modes]
    report_path = BUILD_DIR / "build-fixtures-report.json"
    # Merge into any existing report so building one new fixture does not
    # erase the recorded results of the others (keyed by source+mode;
    # the fresh job wins).  "ok"/"total" describe this run only, as
    # before; merged counts are reported separately.
    merged: dict[tuple[str, str], dict] = {}
    if report_path.is_file():
        try:
            previous = json.loads(report_path.read_text(encoding="utf-8"))
            for job in previous.get("jobs", []):
                merged[(job.get("source", ""), job.get("mode", ""))] = job
        except (OSError, ValueError):
            merged = {}
    for job in jobs:
        merged[(job["source"], job["mode"])] = job
    all_jobs = [merged[key] for key in sorted(merged)]
    report = {
        "nuitka_version": nuitka_version,
        "python": str(args.python),
        "jobs": all_jobs,
        "ok": sum(1 for j in jobs if j["status"] == "ok"),
        "total": len(jobs),
        "merged_ok": sum(1 for j in all_jobs if j["status"] == "ok"),
        "merged_total": len(all_jobs),
    }
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n{report['ok']}/{report['total']} builds ok; report: {report_path.relative_to(ROOT)}")
    for job in jobs:
        if job["status"] != "ok":
            print(f"  failed: {job['source']} ({job['mode']}): {job['status']} -- {job['error']}")
    return 0 if report["ok"] == report["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
