"""Command-line interface for nuitka-decompiler.

Usage:
    nuitka-decompiler -i <input> -o <output_dir>

Exit codes:
    0  analysis completed (warnings may still have been reported)
    1  unexpected failure while running the pipeline
    2  usage error, or input rejected (missing / empty / .py source file)
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .pipeline import (
    DEFAULT_STAGE_TIMEOUT,
    InputError,
    detect_libraries,
    resolve_jobs,
    run_pipeline,
)

__all__ = ["main", "build_parser"]

_DEFAULT_OUTPUT = "./nuitka-decompiled"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="nuitka-decompiler",
        description=(
            "Recover readable Python modules, constants and structure "
            "from a Nuitka-compiled binary (standalone, onefile, or "
            "extension module)."
        ),
        epilog=(
            "Example:\n"
            "  nuitka-decompiler -i ./my_app -o ./recovered\n"
            "  nuitka-decompiler -i ./my_app.exe -o ./recovered --quiet\n"
            "  nuitka-decompiler -i ./my_app -o ./recovered -j 4\n"
            "      (-j/--j/-jobs/--jobs <n>: use n CPU cores / worker\n"
            "       processes for speed; output is identical for any n)\n\n"
            "Disassembly (lift events and body recovery for x86-64, "
            "x86-32,\n"
            "arm64 and arm32) uses built-in pure-Python decoders; "
            "there is no\n"
            "native disassembler to install.\n\n"
            "Optional libraries (the core needs none and runs without "
            "them):\n"
            '  pip install "nuitka-decompiler[onefile]"  zstandard: '
            "onefile zstd\n"
            "      (Python 3.14+ stdlib compression.zstd, system "
            "libzstd and the\n"
            "      zstd CLI are automatic fallbacks)\n"
            '  pip install "nuitka-decompiler[all]"      zstandard '
            "(same as [onefile])\n"
            "On Termux/Android a zstandard wheel may not exist; "
            "plain\n"
            "'pip install .' still works there because the core is "
            "pure Python.\n"
            "Run with --check-libraries to see what is available.\n\n"
            "Exit codes: 0 = completed, 1 = pipeline failure, "
            "2 = usage error or rejected input."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-i", "--input", required=False, default=None, metavar="<input>",
        help="compiled Nuitka binary to decompile (executable, onefile, "
             "or .so/.pyd extension module)",
    )
    parser.add_argument(
        "-o", "--output", default=_DEFAULT_OUTPUT, metavar="<output_dir>",
        help="directory for recovered modules and reports "
             "(default: %(default)s)",
    )
    jobs_help = (
        "number of CPU cores / worker processes to use for "
        "speed (parallel stages run in separate processes); "
        "1 = sequential, default = min(4, cpu count); output "
        "files are identical for any value. Also: -j4, --jobs=4"
    )
    # One action per alias pair: Python 3.13+ collapses a long alias
    # list into "-j, --j, -jobs, --jobs <cores>", which no longer
    # shows each flag taking a value.
    parser.add_argument(
        "-j", "--j", dest="jobs", type=int,
        default=None, metavar="<cores>", help=jobs_help,
    )
    parser.add_argument(
        "-jobs", "--jobs", dest="jobs", type=int,
        default=None, metavar="<cores>", help=jobs_help,
    )
    progress_group = parser.add_mutually_exclusive_group()
    progress_group.add_argument(
        "--progress", dest="progress_mode", action="store_const",
        const="always", default="auto",
        help="force the pip-style progress bar on stderr (percent, "
             "stage, ETA), even when stderr is not a terminal",
    )
    progress_group.add_argument(
        "--no-progress", dest="progress_mode", action="store_const",
        const="never",
        help="disable the progress bar (plain stage lines on stderr; "
             "use --quiet for silence)",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true",
        help="suppress progress output on stderr (summary still printed)",
    )
    parser.add_argument(
        "--stage-timeout", type=float, default=DEFAULT_STAGE_TIMEOUT,
        metavar="<seconds>",
        help="deadline for each analysis stage in seconds "
             "(default: %(default)s; 0 disables)",
    )
    parser.add_argument(
        "--check-libraries", action="store_true",
        help="report optional library availability (zstandard, "
             "stdlib compression.zstd) and exit; "
             "no input needed",
    )
    parser.add_argument(
        "--version", action="version",
        version="nuitka-decompiler %s" % __version__,
        help="print version and exit",
    )
    return parser


def _print_libraries(libraries):
    for name in ("zstandard", "compression.zstd"):
        info = libraries.get(name) or {}
        if info.get("available"):
            state = "available"
            if info.get("version"):
                state += " %s" % info["version"]
        else:
            state = "missing (optional)"
        print("  %-18s %s" % (name + ":", state))
        print("  %-18s %s" % ("", info.get("role", "")))
        if not info.get("available"):
            if info.get("fallback"):
                print("  %-18s fallback: %s" % ("", info["fallback"]))
            if info.get("install_hint"):
                print("  %-18s install: %s" % ("", info["install_hint"]))


def _print_summary(result, jobs=None):
    stats = result.get("stats") or {}
    fmt = result.get("format") or {}
    print("nuitka-decompiler %s" % __version__)
    print("  input:     %s" % result.get("input", ""))
    if fmt:
        print(
            "  format:    %s (%s, %s-bit)  nuitka=%s  onefile=%s  python=%s"
            % (
                fmt.get("format"),
                fmt.get("arch"),
                fmt.get("bits"),
                fmt.get("is_nuitka"),
                fmt.get("is_onefile"),
                fmt.get("python_version"),
            )
        )
    print("  modules:   %d" % stats.get("modules", 0))
    print("  functions: %d" % stats.get("functions", 0))
    print("  constants: %d" % stats.get("constants", 0))
    print("  bytecode:  %d" % stats.get("bytecode", 0))
    print("  attributed:%d" % stats.get("attributed", 0))
    print("  bodies:    %d complete, %d partial"
          % (stats.get("bodies_recovered", 0),
             stats.get("bodies_partial", 0)))
    print("  pyc->py:   %d compiled ok"
          % stats.get("bytecode_source_compiled", 0))
    print("  output:    %s" % result.get("output_dir", ""))
    if jobs is not None:
        print("  jobs:      %d core(s)" % jobs)
    libraries = result.get("libraries") or {}
    if libraries:
        parts = []
        for name in ("zstandard",):
            info = libraries.get(name) or {}
            parts.append(
                "%s=%s" % (name, info.get("version") or "present")
                if info.get("available")
                else "%s=missing(optional)" % name
            )
        print("  libraries: %s" % " ".join(parts))
    reports = result.get("reports") or {}
    for kind in ("json", "md"):
        if reports.get(kind):
            print("  report:    %s" % reports[kind])
    for warning in result.get("warnings") or []:
        print("  warning:   %s" % warning)
    for error in result.get("errors") or []:
        print(
            "  error:     [%s] %s" % (error.get("stage", "?"), error.get("error", ""))
        )


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.check_libraries:
        print("nuitka-decompiler %s optional libraries" % __version__)
        _print_libraries(detect_libraries())
        print("  core:      pure Python, no required dependencies")
        return 0

    if not args.input:
        parser.error("the following arguments are required: -i/--input")

    if args.stage_timeout < 0:
        parser.error("--stage-timeout must be >= 0")

    if args.jobs is not None and args.jobs < 1:
        parser.error("-j/--jobs must be >= 1 (number of CPU cores)")
    jobs = resolve_jobs(args.jobs)

    try:
        result = run_pipeline(
            args.input,
            args.output,
            quiet=args.quiet,
            stage_timeout=args.stage_timeout,
            jobs=jobs,
            progress_mode=args.progress_mode,
        )
    except InputError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 1
    except Exception as exc:  # last-resort guard: never dump a traceback
        print("error: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 1

    _print_summary(result, jobs=jobs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
