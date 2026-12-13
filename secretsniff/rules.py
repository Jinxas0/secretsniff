"""Detection rules and line-level scanning for secretsniff."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, List, Optional, Pattern, Sequence, Tuple

IGNORE_SAME_LINE = "secretsniff:ignore"
IGNORE_NEXT_LINE = "secretsniff:ignore-next-line"

SEVERITY_RANK = {"high": 2, "medium": 1}

# Lowercase substrings that mark an assigned value as an obvious placeholder.
PLACEHOLDER_MARKERS = (
    "xxxx",
    "****",
    "....",
    "......",
    "000000",
    "your_",
    "your-",
    "example",
    "changeme",
    "change_me",
    "change-me",
    "placeholder",
    "dummy",
    "sample",
    "redacted",
    "replace_me",
    "insert_",
    "todo",
    "fixme",
    "process.env",
    "os.environ",
    "getenv",
    "${",
    "{{",
    "<",
    ">",
)


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy of *value* in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in Counter(value).values()
    )


def mask_secret(value: str) -> str:
    """Return a redacted preview showing at most the first and last four characters."""
    if len(value) <= 8:
        return "*" * len(value)
    stars = "*" * min(max(len(value) - 8, 1), 12)
    return f"{value[:4]}{stars}{value[-4:]}"


def is_likely_secret(value: str, min_entropy: float) -> bool:
    """Return True when a generic candidate looks random enough to be a real secret."""
    if len(value) < 12:
        return False
    lowered = value.lower()
    if lowered.startswith(("http://", "https://")):
        return False
    if value.isdigit():
        return False
    if len(set(value)) <= 3:
        return False
    if any(marker in lowered for marker in PLACEHOLDER_MARKERS):
        return False
    return shannon_entropy(value) >= min_entropy


@dataclass(frozen=True)
class Rule:
    """A single detection rule."""

    id: str
    description: str
    pattern: Pattern[str]
    severity: str = "high"
    group: int = 0
    min_entropy: Optional[float] = None


@dataclass(frozen=True)
class Finding:
    """A redacted match. The raw secret is deliberately never stored."""

    rule_id: str
    description: str
    severity: str
    path: str
    line: int
    column: int
    preview: str


_RULES: Tuple[Rule, ...] = (
    Rule(
        "aws-access-key-id",
        "AWS access key ID",
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ),
    Rule(
        "github-token",
        "GitHub token",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})\b"
        ),
    ),
    Rule(
        "gitlab-token",
        "GitLab personal access token",
        re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    ),
    Rule(
        "slack-token",
        "Slack token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    ),
    Rule(
        "slack-webhook",
        "Slack incoming webhook URL",
        re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"
        ),
    ),
    Rule(
        "stripe-key",
        "Stripe secret or restricted API key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b"),
    ),
    Rule(
        "google-api-key",
        "Google API key",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ),
    Rule(
        "google-oauth-client-secret",
        "Google OAuth client secret",
        re.compile(r"\bGOCSPX-[A-Za-z0-9_\-]{20,}\b"),
    ),
    Rule(
        "sendgrid-api-key",
        "SendGrid API key",
        re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"),
    ),
    Rule(
        "npm-token",
        "npm access token",
        re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
    ),
    Rule(
        "pypi-token",
        "PyPI API token",
        re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{20,}\b"),
    ),
    Rule(
        "openai-api-key",
        "OpenAI API key",
        re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}\b"),
    ),
    Rule(
        "anthropic-api-key",
        "Anthropic API key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    ),
    Rule(
        "private-key",
        "Private key block",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9]+ )*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
        ),
    ),
    Rule(
        "jwt",
        "JSON Web Token",
        re.compile(
            r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"
        ),
        severity="medium",
    ),
    Rule(
        "url-credentials",
        "Credentials embedded in a URL",
        re.compile(
            r"\b[a-z][a-z0-9+.\-]*://[^/\s:@\"']+:[^/\s:@\"']+@[^\s/\"']+",
            re.IGNORECASE,
        ),
        severity="medium",
    ),
    Rule(
        "telegram-bot-token",
        "Telegram bot token",
        re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b"),
    ),
    Rule(
        "discord-webhook",
        "Discord webhook URL",
        re.compile(
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{30,}"
        ),
    ),
    Rule(
        "bearer-token",
        "Bearer token",
        re.compile(r"\bBearer\s+([A-Za-z0-9_\-\.=]{20,})"),
        severity="medium",
        group=1,
        min_entropy=3.0,
    ),
    Rule(
        "generic-secret",
        "Hardcoded secret assigned to a secret-like key",
        re.compile(
            r"""(?i)(?:api[_-]?key|apikey|api[_-]?secret|"""
            r"""secret(?:[_-]?(?:key|access[_-]?key))?|private[_-]?key|"""
            r"""access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|"""
            r"""token|password|passwd|pwd)"""
            r"""["']?\s*(?::=|=>|[:=])\s*["']([^"'\s]{12,})["']"""
        ),
        severity="medium",
        group=1,
        min_entropy=3.0,
    ),
)

RULES: Tuple[Rule, ...] = _RULES
ENTROPY_RULE_IDS = frozenset(rule.id for rule in RULES if rule.min_entropy is not None)


@dataclass(frozen=True)
class _Candidate:
    rule: Rule
    start: int
    end: int
    secret: str


def _scan_line(
    line: str,
    path: str,
    line_number: int,
    disabled: Iterable[str],
    rules: Sequence[Rule],
) -> List[Finding]:
    disabled_set = set(disabled)
    candidates: List[_Candidate] = []
    for rule in rules:
        if rule.id in disabled_set:
            continue
        for match in rule.pattern.finditer(line):
            secret = match.group(rule.group)
            if secret is None:
                continue
            if rule.min_entropy is not None and not is_likely_secret(
                secret, rule.min_entropy
            ):
                continue
            start, end = match.span(rule.group)
            candidates.append(_Candidate(rule, start, end, secret))

    # Prefer specific, high-severity rules over broad ones covering the same span.
    candidates.sort(
        key=lambda c: (
            -SEVERITY_RANK.get(c.rule.severity, 0),
            c.rule.min_entropy is not None,
            -(c.end - c.start),
            c.start,
        )
    )
    kept: List[_Candidate] = []
    for candidate in candidates:
        overlaps = any(
            candidate.start < other.end and candidate.end > other.start
            for other in kept
        )
        if not overlaps:
            kept.append(candidate)
    kept.sort(key=lambda c: c.start)

    return [
        Finding(
            rule_id=c.rule.id,
            description=c.rule.description,
            severity=c.rule.severity,
            path=path,
            line=line_number,
            column=c.start + 1,
            preview=mask_secret(c.secret),
        )
        for c in kept
    ]


def scan_lines(
    text: str,
    path: str,
    disabled_rules: Iterable[str] = (),
    rules: Sequence[Rule] = RULES,
) -> List[Finding]:
    """Scan *text* line by line and return redacted findings."""
    disabled = set(disabled_rules)
    lines = text.splitlines()
    findings: List[Finding] = []
    for index, line in enumerate(lines):
        if IGNORE_SAME_LINE in line:
            continue
        if index > 0 and IGNORE_NEXT_LINE in lines[index - 1]:
            continue
        findings.extend(_scan_line(line, path, index + 1, disabled, rules))
    return findings
