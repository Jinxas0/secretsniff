"""Command line interface for secretsniff."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from typing import List, Optional, Sequence, TextIO

from . import __version__
from .ignore import DEFAULT_IGNORE_FILE, IgnoreRules
from .rules import ENTROPY_RULE_IDS
from .scanner import (
    DEFAULT_MAX_SIZE,
    ScanResult,
    ScannerError,
    scan_paths,
    scan_staged,
)

_COLORS = {"high": "\033[1;31m", "medium": "\033[33m"}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_GREEN = "\033[32m"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretsniff",
        description="Find accidentally committed secrets in files and staged git changes.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="Files or directories to scan (default: current directory).",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan files staged in the git index instead of the working tree.",
    )
    parser.add_argument(
        "--json", action="store_true", help="Print findings as JSON."
    )
    parser.add_argument(
        "--no-entropy",
        action="store_true",
        help="Disable the keyword and bearer-token rules that rely on entropy checks.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Skip files or directories matching this glob (repeatable).",
    )
    parser.add_argument(
        "--ignore-file",
        metavar="FILE",
        help=f"Path to an ignore file (default: {DEFAULT_IGNORE_FILE} in the current directory).",
    )
    parser.add_argument(
        "--max-size",
        type=int,
        default=DEFAULT_MAX_SIZE,
        metavar="BYTES",
        help=f"Skip files larger than this many bytes (default: {DEFAULT_MAX_SIZE}).",
    )
    parser.add_argument(
        "--no-color", action="store_true", help="Disable colored output."
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def _paint(text: str, color: str, enabled: bool) -> str:
    if not enabled or not color:
        return text
    return f"{color}{text}{_RESET}"


def _plural(count: int, singular: str) -> str:
    return singular if count == 1 else singular + "s"


def format_text(result: ScanResult, color: bool = False) -> str:
    findings = result.findings
    lines: List[str] = []
    for finding in findings:
        severity = finding.severity.upper()
        severity_field = _paint(
            f"{severity:<6}", _COLORS.get(finding.severity, ""), color
        )
        rule_field = _paint(finding.rule_id, _BOLD, color)
        lines.append(
            f"{severity_field}  {rule_field}  "
            f"{finding.path}:{finding.line}:{finding.column}"
        )
        detail = f"{finding.description} - {finding.preview}"
        lines.append(_paint(f"        {detail}", _DIM, color))

    if findings:
        files = len({f.path for f in findings})
        counts = Counter(f.severity for f in findings)
        breakdown = ", ".join(
            f"{counts[sev]} {sev}" for sev in ("high", "medium") if counts.get(sev)
        )
        summary = (
            f"Found {len(findings)} potential {_plural(len(findings), 'secret')} in "
            f"{files} {_plural(files, 'file')} "
            f"(scanned {result.files_scanned} {_plural(result.files_scanned, 'file')}): "
            f"{breakdown}."
        )
        summary_color = _COLORS["high"] if counts.get("high") else _COLORS["medium"]
        summary_line = _paint(summary, summary_color, color)
    else:
        summary = (
            f"No secrets found (scanned {result.files_scanned} "
            f"{_plural(result.files_scanned, 'file')})."
        )
        summary_line = _paint(summary, _GREEN, color)

    if lines:
        lines.append("")
    lines.append(summary_line)
    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    counts = Counter(f.severity for f in result.findings)
    payload = {
        "findings": [
            {
                "rule": f.rule_id,
                "description": f.description,
                "severity": f.severity,
                "path": f.path,
                "line": f.line,
                "column": f.column,
                "preview": f.preview,
            }
            for f in result.findings
        ],
        "summary": {
            "files_scanned": result.files_scanned,
            "findings": len(result.findings),
            "by_severity": {
                sev: counts[sev] for sev in ("high", "medium") if counts.get(sev)
            },
        },
    }
    return json.dumps(payload, indent=2)


def _load_ignore_rules(explicit_path: Optional[str]) -> IgnoreRules:
    if explicit_path:
        try:
            return IgnoreRules.from_file(explicit_path)
        except OSError as exc:
            raise ScannerError(
                f"cannot read ignore file {explicit_path}: {exc}"
            ) from exc
    default_path = os.path.join(os.getcwd(), DEFAULT_IGNORE_FILE)
    if os.path.isfile(default_path):
        try:
            return IgnoreRules.from_file(default_path)
        except OSError as exc:
            raise ScannerError(
                f"cannot read ignore file {default_path}: {exc}"
            ) from exc
    return IgnoreRules()


def _write(stream: TextIO, text: str) -> None:
    payload = text + "\n"
    try:
        stream.write(payload)
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "utf-8"
        safe = payload.encode(encoding, errors="replace").decode(
            encoding, errors="replace"
        )
        stream.write(safe)
    stream.flush()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_size < 1:
        parser.error("--max-size must be a positive number of bytes")
    if args.staged and len(args.paths) > 1:
        parser.error("--staged accepts at most one PATH")

    color = (
        not args.no_color
        and not os.environ.get("NO_COLOR")
        and hasattr(sys.stdout, "isatty")
        and sys.stdout.isatty()
    )
    disabled = set(ENTROPY_RULE_IDS) if args.no_entropy else set()

    try:
        ignore_rules = _load_ignore_rules(args.ignore_file)
        if args.staged:
            root = args.paths[0] if args.paths else "."
            result = scan_staged(
                root,
                ignore_rules=ignore_rules,
                max_size=args.max_size,
                disabled_rules=disabled,
            )
        else:
            result = scan_paths(
                args.paths or ["."],
                ignore_rules=ignore_rules,
                excludes=args.exclude,
                max_size=args.max_size,
                disabled_rules=disabled,
            )
    except (ScannerError, OSError) as exc:
        _write(sys.stderr, f"secretsniff: error: {exc}")
        return 2

    output = format_json(result) if args.json else format_text(result, color=color)
    _write(sys.stdout, output)
    return 1 if result.findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
