"""Pattern detectors for secrets and personal data.

The rules are deliberately conservative: a false negative is cheaper than
corrupting a file. Everything runs locally; nothing is transmitted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, Optional


@dataclass(frozen=True)
class Finding:
    """A single detected value inside a piece of text."""

    label: str
    value: str
    start: int
    end: int


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _valid_card(match: "re.Match[str]") -> bool:
    return _luhn(match.group(0))


@dataclass(frozen=True)
class Rule:
    label: str
    pattern: "re.Pattern[str]"
    group: int = 0
    validate: Optional[Callable[["re.Match[str]"], bool]] = None


RULES = (
    Rule(
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    Rule("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    Rule("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    Rule(
        "JWT",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
    ),
    Rule("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    Rule(
        "IPV4",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
        ),
    ),
    Rule("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{10,}")),
    Rule(
        "CREDENTIAL",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd)\b"
            r"\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{6,})[\"']?"
        ),
        group=1,
    ),
    Rule(
        "CREDIT_CARD",
        re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
        validate=_valid_card,
    ),
    Rule(
        "PHONE",
        re.compile(
            r"(?<![\w.])\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?\d[\d\s.-]{6,12}\d(?![\w.])"
        ),
    ),
)


def detect(text: str, rules: "Iterable[Rule]" = None) -> list:
    """Return non-overlapping findings, ordered by position.

    When two rules match the same span the longer (more specific) one wins.
    *rules* defaults to the built-in :data:`RULES`; pass a larger tuple
    (for example from :func:`masklog.config.load_all_rules`) to include
    user-defined rules.
    """

    candidates = []
    for rule in RULES if rules is None else rules:
        for match in rule.pattern.finditer(text):
            if rule.validate is not None and not rule.validate(match):
                continue
            start, end = match.span(rule.group)
            candidates.append(Finding(rule.label, text[start:end], start, end))

    candidates.sort(key=lambda finding: (finding.start, -(finding.end - finding.start)))

    kept = []
    last_end = -1
    for finding in candidates:
        if finding.start >= last_end:
            kept.append(finding)
            last_end = finding.end
    return kept
