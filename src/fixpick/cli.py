"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import report
from ._version import __version__
from .analyze import analyze
from .lockfiles import Inventory, LockfileError, discover, parse_spec, read_path
from .sources import FetchError, Sources

STATUSES = ("fix-still-affected", "fix-revised", "no-fix", "fix-clean")

DESCRIPTION = """\
For each dependency covered by a published security advisory, show the minimum
fixed version, whether that version is itself covered by another advisory,
whether the advisory changed its fix after it was published, and the lowest
release that clears every known advisory.

Reads requirements*.txt, package-lock.json, npm-shrinkwrap.json, poetry.lock,
uv.lock and pylock.toml. With no paths, reads those in the current directory.
"""

EPILOG = """\
exit status: 0 nothing matched --fail-on, 1 a finding matched --fail-on,
2 bad usage, unreadable input or a failed request.

Data comes from api.osv.dev, pypi.org, registry.npmjs.org and, for advisory
history, api.github.com. Set GITHUB_TOKEN to raise the GitHub rate limit.
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="fixpick",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("paths", nargs="*", type=Path, help="lockfiles, requirements files or folders")
    p.add_argument(
        "-p",
        "--package",
        action="append",
        default=[],
        metavar="SPEC",
        help="check one package: name==version (PyPI) or name@version (npm); repeatable",
    )
    p.add_argument(
        "-f", "--format", choices=("text", "json", "markdown"), default="text", help="report format"
    )
    p.add_argument("-o", "--output", type=Path, help="write the report to this file")
    p.add_argument(
        "--no-history",
        action="store_true",
        help="skip the advisory history check (saves api.github.com requests)",
    )
    p.add_argument(
        "--fail-on",
        default="any",
        metavar="LIST",
        help="comma-separated statuses that set exit status 1: any, never or "
        + ", ".join(STATUSES)
        + " (default: any)",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="list skipped lines and progress")
    p.add_argument("--version", action="version", version=f"fixpick {__version__}")
    return p


def _fail_set(text: str) -> set[str]:
    items = {s.strip() for s in text.split(",") if s.strip()}
    if items == {"any"}:
        return set(STATUSES)
    if items == {"never"}:
        return set()
    bad = items - set(STATUSES)
    if bad:
        raise ValueError(f"unknown --fail-on value: {', '.join(sorted(bad))}")
    return items


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    err = sys.stderr

    try:
        fail_on = _fail_set(args.fail_on)
    except ValueError as e:
        print(f"fixpick: {e}", file=err)
        return 2

    inv = Inventory()
    try:
        for spec in args.package:
            inv.add(parse_spec(spec), "--package")
        paths: list[Path] = list(args.paths)
        if not paths and not args.package:
            paths = [Path(".")]
        for path in paths:
            if path.is_dir():
                found = discover(path)
                if not found:
                    raise LockfileError(f"{path}: no requirements file or lockfile found")
                for f in found:
                    read_path(f, inv)
            elif path.is_file():
                read_path(path, inv)
            else:
                raise LockfileError(f"{path}: no such file or directory")
    except LockfileError as e:
        print(f"fixpick: {e}", file=err)
        return 2

    if args.verbose:
        for line in inv.skipped:
            print(f"skipped {line}", file=err)
    if not inv.dependencies:
        print("fixpick: no pinned dependencies found", file=err)
        return 2

    sources = Sources(github_token=os.environ.get("GITHUB_TOKEN") or None)
    progress = (lambda m: print(m, file=err)) if args.verbose else None
    try:
        findings = analyze(
            inv.dependencies, sources, history=not args.no_history, progress=progress
        )
    except FetchError as e:
        print(f"fixpick: request failed: {e}", file=err)
        return 2
    if sources.history_error:
        print(
            "fixpick: advisory history skipped for some advisories "
            f"({sources.history_error}). Set GITHUB_TOKEN or pass --no-history.",
            file=err,
        )

    checked = len(inv.dependencies)
    if args.format == "json":
        out = report.as_json(findings, inv.skipped, checked)
    elif args.format == "markdown":
        out = report.markdown(findings, checked)
    else:
        out = report.text(findings, inv.skipped, checked)

    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        stream = sys.stdout
        try:
            stream.write(out)
        except UnicodeEncodeError:
            stream.buffer.write(out.encode("utf-8"))
        stream.flush()

    return 1 if any(f.status in fail_on for f in findings) else 0
