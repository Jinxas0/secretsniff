"""Ignore file handling for secretsniff."""

from __future__ import annotations

import fnmatch
from typing import Iterable, List

DEFAULT_IGNORE_FILE = ".secretsniffignore"


class IgnoreRules:
    """A small gitignore-style matcher for relative file paths."""

    def __init__(self, patterns: Iterable[str] = ()) -> None:
        self.patterns: List[str] = list(patterns)

    @classmethod
    def from_lines(cls, lines: Iterable[str]) -> "IgnoreRules":
        patterns = []
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(line)
        return cls(patterns)

    @classmethod
    def from_file(cls, path: str) -> "IgnoreRules":
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_lines(handle)

    def matches(self, rel_path: str) -> bool:
        rel = rel_path.replace("\\", "/")
        while rel.startswith("./"):
            rel = rel[2:]
        rel = rel.strip("/")
        parts = rel.split("/")
        ignored = False
        for raw_pattern in self.patterns:
            negated = raw_pattern.startswith("!")
            pattern = raw_pattern[1:] if negated else raw_pattern
            pattern = pattern.strip().lstrip("/").rstrip("/")
            if not pattern:
                continue
            hit = (
                fnmatch.fnmatchcase(rel, pattern)
                or rel == pattern
                or rel.startswith(pattern + "/")
                or (
                    "/" not in pattern
                    and any(fnmatch.fnmatchcase(part, pattern) for part in parts)
                )
            )
            if hit:
                ignored = not negated
        return ignored
