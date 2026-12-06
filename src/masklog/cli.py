"""Command-line interface for masklog."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Iterable, List

from . import __version__
from .config import ConfigError, load_all_rules
from .detectors import Finding, detect
from .redactor import redact

#: Directories that never contain useful application logs. Scanning them only
#: produces noise (and may read large binary objects), so directory walks skip
#: them by default.
SKIP_DIRS = frozenset(
    {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}
)


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _iter_files(paths: Iterable[str]) -> Iterable[str]:
    for raw in paths:
        if raw == "-":
            yield "-"
            continue
        path = Path(raw)
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if not child.is_file():
                    continue
                if any(part in SKIP_DIRS for part in child.relative_to(path).parts[:-1]):
                    continue
                yield str(child)
        else:
            yield raw


def _line_and_column(text: str, index: int):
    line = text.count("\n", 0, index) + 1
    column = index - text.rfind("\n", 0, index)
    return line, column


def _preview(value: str, keep: int = 2) -> str:
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}***{value[-keep:]}"


def _select(findings: List[Finding], args: argparse.Namespace) -> List[Finding]:
    only = {label.upper() for label in getattr(args, "only", ())}
    exclude = {label.upper() for label in getattr(args, "exclude", ())}
    selected = findings
    if only:
        selected = [finding for finding in selected if finding.label.upper() in only]
    if exclude:
        selected = [
            finding for finding in selected if finding.label.upper() not in exclude
        ]
    return selected


def _finding_json(text: str, finding: Finding) -> dict:
    line, column = _line_and_column(text, finding.start)
    return {
        "label": finding.label,
        "line": line,
        "column": column,
        "length": finding.end - finding.start,
    }


def _labels(args: argparse.Namespace) -> int:
    for rule in sorted(args.rules, key=lambda item: item.label):
        print(rule.label)
    return 0


def _scan(args: argparse.Namespace) -> int:
    total = 0
    report = {}
    counts = {}
    for path in _iter_files(args.paths):
        text = _read(path)
        findings = _select(detect(text, args.rules), args)
        if not findings:
            continue
        total += len(findings)
        report[path] = [_finding_json(text, finding) for finding in findings]
        for finding in findings:
            counts[finding.label] = counts.get(finding.label, 0) + 1
        if args.json or args.quiet:
            continue
        for finding in findings:
            line, column = _line_and_column(text, finding.start)
            print(
                f"{path}:{line}:{column}  "
                f"{finding.label:<15} {_preview(finding.value)}"
            )

    if args.json:
        print(
            json.dumps(
                {"total": total, "counts": counts, "files": report},
                indent=2,
                sort_keys=True,
            )
        )
    elif total == 0 and not args.quiet:
        print("No secrets or personal data detected.", file=sys.stderr)
    elif args.stats and not args.quiet:
        summary = " ".join(
            f"{label}={count}" for label, count in sorted(counts.items())
        )
        print(f"summary: {total} finding(s) — {summary}", file=sys.stderr)
    return 1 if (args.fail_on_find and total) else 0


def _redact(args: argparse.Namespace) -> int:
    targets = list(_iter_files(args.paths))
    if len(targets) > 1 and not args.output and not args.in_place:
        print(
            "error: redacting multiple files needs -o/--output or --in-place",
            file=sys.stderr,
        )
        return 2

    for path in targets:
        text = _read(path)
        findings = _select(detect(text, args.rules), args)
        if not findings:
            if not args.quiet:
                print(f"{path}: clean", file=sys.stderr)
            continue

        output = redact(text, findings, style=args.style)
        if args.in_place:
            if path == "-":
                sys.stdout.write(output)
            else:
                Path(path).write_text(output, encoding="utf-8")
                if not args.quiet:
                    print(f"{path}: redacted {len(findings)} item(s) in place")
        elif args.output:
            destination = Path(args.output)
            if len(targets) > 1:
                destination = destination / Path(path).name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(output, encoding="utf-8")
            if not args.quiet:
                print(f"{path} -> {destination} ({len(findings)} redacted)")
        else:
            sys.stdout.write(output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="masklog",
        description="Detect and mask secrets and personal data in files and logs.",
    )
    parser.add_argument(
        "--version", action="version", version=f"masklog {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan", help="report findings without changing any file"
    )
    scan.add_argument("paths", nargs="+", metavar="PATH")
    scan.add_argument("--json", action="store_true", help="emit JSON")
    scan.add_argument("--quiet", action="store_true", help="suppress finding output")
    scan.add_argument(
        "--fail-on-find",
        action="store_true",
        help="exit with status 1 when anything is detected",
    )
    scan.add_argument(
        "--only",
        action="append",
        default=[],
        metavar="LABEL",
        help="only report these labels (repeatable), e.g. --only EMAIL",
    )
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="LABEL",
        help="skip these labels (repeatable), e.g. --exclude PHONE",
    )
    scan.add_argument(
        "--stats", action="store_true", help="print a per-label summary"
    )
    scan.set_defaults(func=_scan)

    redact_parser = subparsers.add_parser(
        "redact", help="write a redacted copy of each file"
    )
    redact_parser.add_argument("paths", nargs="+", metavar="PATH")
    redact_parser.add_argument("-o", "--output", metavar="PATH")
    redact_parser.add_argument("--in-place", action="store_true")
    redact_parser.add_argument(
        "--style", choices=("placeholder", "stars"), default="placeholder"
    )
    redact_parser.add_argument(
        "--only",
        action="append",
        default=[],
        metavar="LABEL",
        help="only redact these labels (repeatable), e.g. --only EMAIL",
    )
    redact_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="LABEL",
        help="skip these labels (repeatable), e.g. --exclude PHONE",
    )
    redact_parser.add_argument("--quiet", action="store_true")
    redact_parser.set_defaults(func=_redact)

    labels_parser = subparsers.add_parser(
        "labels", help="list the labels that can be passed to --only/--exclude"
    )
    labels_parser.set_defaults(func=_labels)

    return parser


def main(argv: List[str] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.rules = load_all_rules()
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        return args.func(args)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
