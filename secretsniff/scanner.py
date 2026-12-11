"""Filesystem and git-index scanning for secretsniff."""

from __future__ import annotations

import fnmatch
import os
import subprocess
from dataclasses import dataclass, field
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple

from .ignore import IgnoreRules
from .rules import Finding, scan_lines

DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "node_modules",
        "bower_components",
        "vendor",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        ".gradle",
        "Pods",
    }
)

BINARY_SNIFF_BYTES = 8192
DEFAULT_MAX_SIZE = 2 * 1024 * 1024


class ScannerError(Exception):
    """Raised for operational failures that should be shown to the user."""


@dataclass
class ScanResult:
    files_scanned: int = 0
    findings: List[Finding] = field(default_factory=list)


def _norm_rel(path: str) -> str:
    return path.replace("\\", "/")


def _matches_exclude(rel_path: str, name: str, patterns: Sequence[str]) -> bool:
    for raw in patterns:
        pattern = _norm_rel(raw.strip()).rstrip("/")
        if not pattern:
            continue
        if fnmatch.fnmatchcase(name, pattern) or fnmatch.fnmatchcase(
            rel_path, pattern
        ):
            return True
        if rel_path == pattern or rel_path.startswith(pattern + "/"):
            return True
    return False


def _iter_directory(
    root: str, excludes: Sequence[str]
) -> Iterator[Tuple[str, str]]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir_posix = "" if rel_dir == "." else _norm_rel(rel_dir)
        kept_dirs = []
        for name in sorted(dirnames):
            if name in DEFAULT_EXCLUDED_DIRS:
                continue
            rel = f"{rel_dir_posix}/{name}" if rel_dir_posix else name
            if _matches_exclude(rel, name, excludes):
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs
        for name in sorted(filenames):
            rel = f"{rel_dir_posix}/{name}" if rel_dir_posix else name
            if _matches_exclude(rel, name, excludes):
                continue
            yield os.path.join(dirpath, name), rel


def _decode_scannable(data: bytes) -> Optional[str]:
    if b"\x00" in data[:BINARY_SNIFF_BYTES]:
        return None
    return data.decode("utf-8", errors="replace")


def _read_scannable(path: str, max_size: int) -> Optional[str]:
    try:
        size = os.stat(path).st_size
    except OSError:
        return None
    if size > max_size:
        return None
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_size + 1)
    except OSError:
        return None
    if len(data) > max_size:
        return None
    return _decode_scannable(data)


def _scan_file(
    full_path: str,
    display_path: str,
    ignores: IgnoreRules,
    max_size: int,
    disabled_rules: Iterable[str],
    result: ScanResult,
    apply_ignore: bool,
) -> None:
    if apply_ignore and ignores.matches(display_path):
        return
    text = _read_scannable(full_path, max_size)
    if text is None:
        return
    result.files_scanned += 1
    result.findings.extend(scan_lines(text, display_path, disabled_rules))


def scan_paths(
    paths: Sequence[str],
    *,
    ignore_rules: Optional[IgnoreRules] = None,
    excludes: Sequence[str] = (),
    max_size: int = DEFAULT_MAX_SIZE,
    disabled_rules: Iterable[str] = (),
) -> ScanResult:
    """Scan files and directories on disk.

    Explicitly listed files are always scanned, even if an ignore rule matches
    them. Files discovered by walking a directory are filtered by *ignore_rules*
    and *excludes*.
    """
    result = ScanResult()
    ignores = ignore_rules or IgnoreRules()
    for raw_path in paths:
        target = os.path.abspath(raw_path)
        if not os.path.exists(target):
            raise ScannerError(f"path does not exist: {raw_path}")
        if os.path.isfile(target):
            display = _norm_rel(os.path.normpath(raw_path))
            _scan_file(
                target,
                display,
                ignores,
                max_size,
                disabled_rules,
                result,
                apply_ignore=False,
            )
        elif os.path.isdir(target):
            norm = os.path.normpath(raw_path)
            if norm == "." or os.path.isabs(norm):
                prefix = ""
            else:
                prefix = _norm_rel(norm).rstrip("/") + "/"
            for full_path, rel in _iter_directory(target, excludes):
                _scan_file(
                    full_path,
                    prefix + rel,
                    ignores,
                    max_size,
                    disabled_rules,
                    result,
                    apply_ignore=True,
                )
        else:
            raise ScannerError(f"not a file or directory: {raw_path}")
    result.findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return result


def _run_git(args: Sequence[str], cwd: Optional[str] = None) -> "subprocess.CompletedProcess[bytes]":
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def _git_toplevel(root: str) -> str:
    try:
        completed = _run_git(["-C", root, "rev-parse", "--show-toplevel"])
    except FileNotFoundError as exc:
        raise ScannerError(
            "git executable not found; --staged requires git on PATH"
        ) from exc
    if completed.returncode != 0:
        raise ScannerError(f"not a git repository: {root}")
    return completed.stdout.decode("utf-8", errors="replace").strip()


def scan_staged(
    root: str = ".",
    *,
    ignore_rules: Optional[IgnoreRules] = None,
    max_size: int = DEFAULT_MAX_SIZE,
    disabled_rules: Iterable[str] = (),
) -> ScanResult:
    """Scan the content staged in the git index under *root*."""
    top = _git_toplevel(root)
    ignores = ignore_rules or IgnoreRules()
    completed = _run_git(
        ["-C", top, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"]
    )
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", errors="replace").strip()
        raise ScannerError(f"git diff failed: {message or 'unknown error'}")
    result = ScanResult()
    raw_paths = completed.stdout.decode("utf-8", errors="surrogateescape").split("\x00")
    for rel in raw_paths:
        if not rel or ignores.matches(rel):
            continue
        blob = _run_git(["-C", top, "show", f":{rel}"])
        if blob.returncode != 0:
            continue
        data = blob.stdout
        if len(data) > max_size:
            continue
        text = _decode_scannable(data)
        if text is None:
            continue
        result.files_scanned += 1
        result.findings.extend(scan_lines(text, rel, disabled_rules))
    result.findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return result
