"""Behavior fixture: deterministic side effects for equivalence testing.

Covers, in one small program: several stdlib imports, module globals that
are mutated while running, argv handling, an environment variable, files
written and read back inside the current working directory, a nonzero
exit code on an argv-selected path, and the ``__main__`` guard.

Deterministic and safe: no time, random, network or absolute paths; the
only files touched are ``behavior_notes.txt`` and
``behavior_data/result.json`` relative to the working directory, so the
measurement harness can run each side in its own temporary directory and
compare the resulting files byte for byte.

Usage:
    behavior_cases [name] [number]   # normal path, exit 0
    behavior_cases --fail            # failure path, exit 3
    BEHAVIOR_CASES_TOKEN=... behavior_cases
"""

import hashlib
import json
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path

GREETING = "حالات السلوك"
DEFAULT_NAME = "زائر"
DEFAULT_NUMBER = 7
ENV_VAR = "BEHAVIOR_CASES_TOKEN"
FAIL_EXIT_CODE = 3

# Module globals mutated during the run; the transcript prints them before
# and after so a recovery that drops the mutations is caught.
COUNTER = 0
EVENTS = []
STATE = {"stage": "init", "visits": 0}


def bump(amount):
    """Mutate the global counter and return its new value."""
    global COUNTER
    COUNTER += amount
    return COUNTER


def record(event):
    """Append to the global event log and advance the global state."""
    EVENTS.append(event)
    STATE["visits"] += 1
    STATE["stage"] = event
    return len(EVENTS)


def parse_args(argv):
    """Split argv into (name, number, fail_flag) with fixed defaults."""
    fail = "--fail" in argv
    positional = [arg for arg in argv if not arg.startswith("--")]
    name = positional[0] if positional else DEFAULT_NAME
    number = int(positional[1]) if len(positional) > 1 else DEFAULT_NUMBER
    return name, number, fail


def summarize(name, number, token):
    """Build the deterministic summary dict from globals and inputs."""
    letters = Counter(re.sub(r"\s+", "", name))
    return {
        "greeting": GREETING,
        "name": name,
        "number": number,
        "square_root": round(math.sqrt(abs(number)), 4),
        "token": token,
        "counter": COUNTER,
        "events": list(EVENTS),
        "state": dict(STATE),
        "letter_counts": dict(sorted(letters.items())),
    }


def write_outputs(summary):
    """Write the summary as JSON plus a notes file; return their paths."""
    data_dir = Path("behavior_data")
    data_dir.mkdir(exist_ok=True)
    result_path = data_dir / "result.json"
    result_path.write_text(
        json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    notes_path = Path("behavior_notes.txt")
    notes_path.write_text(
        f"{GREETING}: {summary['name']}\n"
        f"counter={summary['counter']}\n"
        f"events={','.join(summary['events'])}\n",
        encoding="utf-8",
    )
    return result_path, notes_path


def read_back(paths):
    """Read the written files back and report size and digest per file."""
    report = []
    for path in paths:
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()[:12]
        report.append(f"{path.as_posix()}:{len(data)}:{digest}")
    return report


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    name, number, fail = parse_args(args)
    token = os.environ.get(ENV_VAR, "unset")

    print(f"argv={args!r}")
    print(f"env:{ENV_VAR}={token}")
    print(f"globals-before: counter={COUNTER} events={EVENTS!r} state={STATE!r}")

    record("start")
    bump(number)
    record("counted")
    bump(1)

    summary = summarize(name, number, token)
    result_path, notes_path = write_outputs(summary)
    record("written")

    print(f"globals-after: counter={COUNTER} events={EVENTS!r} state={STATE!r}")
    print("summary=" + json.dumps(summary, ensure_ascii=False, sort_keys=True))
    print("notes=" + notes_path.read_text(encoding="utf-8").replace("\n", "|"))
    print("files=" + ",".join(read_back([result_path, notes_path])))

    if fail:
        print("behavior_cases: failure path requested", file=sys.stderr)
        return FAIL_EXIT_CODE
    print("behavior_cases: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
