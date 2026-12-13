"""Mask secrets and personal data before text leaves the server for an AI provider.

Applied to every string in every model input (alert evidence, incident data, knowledge
documents before they are stored or embedded, assistant questions). IP addresses,
usernames and hostnames are deliberately kept: they are the evidence.

Each replacement says what was removed, e.g. "[REDACTED:password]", so the model (and the
analyst reading its answer) can tell that a value existed without seeing it.
"""

import re
from collections.abc import Callable
from typing import Any

_Pattern = tuple[str, re.Pattern[str], Callable[[re.Match[str]], str] | None]

# Linear time on hostile input: a pattern that scans a run of characters may only start
# at the beginning of that run (negative lookbehind for the same class), and scans that
# can't succeed don't backtrack (possessive quantifiers). Otherwise a 300,000-character
# document of "a.a.a.a..." makes the email pattern rescan the run from every position:
# minutes of CPU (see test_redaction_is_linear_on_hostile_documents).


def _keep_prefix(label: str) -> Callable[[re.Match[str]], str]:
    """Keep group 1 (e.g. 'password=') and mask the rest of the match."""
    return lambda m: f"{m.group(1)}[REDACTED:{label}]"


# A password value: quoted, or one word. Never re-mask an earlier replacement.
_QUOTED_OR_WORD = r"(?!\[REDACTED)(?:\"[^\"]*\"|'[^']*'|[^\s\"',;]+)"

_PATTERNS: list[_Pattern] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S
        ),
        None,
    ),
    (
        "token",
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]{8,}+"
        ),
        None,
    ),
    ("token", re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/-]{16,}=*"), _keep_prefix("token")),
    ("api_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), None),
    ("api_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}"), None),
    ("api_key", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), None),
    ("api_key", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), None),
    # key=value and key: value, as in connection strings, URLs and config dumps.
    (
        "password",
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|client_secret|api[_-]?key|"
            r"access[_-]?token|auth[_-]?token)\s*[=:]\s*)" + _QUOTED_OR_WORD
        ),
        _keep_prefix("password"),
    ),
    # Command-line flags that take a password.
    (
        "password",
        re.compile(
            r"(?i)((?:^|\s)(?:/p:|/password:|--password[= ]|-password\s+|-pw\s+))" + _QUOTED_OR_WORD
        ),
        _keep_prefix("password"),
    ),
    # psexec/plink style: -u <user> -p <password>
    (
        "password",
        re.compile(r"(?i)(\s-u\s+\S+\s+-p\s+)" + _QUOTED_OR_WORD),
        _keep_prefix("password"),
    ),
    # net user <name> <password> [/add] and net use \\host /user:<name> <password>
    (
        "password",
        re.compile(r"(?i)(\bnet(?:\.exe)?\s+user\s+\S+\s+)(?!/)" + _QUOTED_OR_WORD),
        _keep_prefix("password"),
    ),
    (
        "password",
        re.compile(r"(?i)(/user:\S{1,256}+\s+)(?![/*])" + _QUOTED_OR_WORD),
        _keep_prefix("password"),
    ),
    # ConvertTo-SecureString "<password>" -AsPlainText
    (
        "password",
        re.compile(r"(?i)(convertto-securestring\s+(?:-string\s+)?)(?:\"[^\"]*\"|'[^']*')"),
        _keep_prefix("password"),
    ),
    # user:password@host in URLs
    (
        "password",
        re.compile(r"((?<![a-z0-9+.-])[a-z][a-z0-9+.-]*+://[^\s:/@]++:)[^\s@/]++(?=@)", re.I),
        _keep_prefix("password"),
    ),
    (
        "email",
        re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]++@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b"),
        None,
    ),
    ("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), None),
]

_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def redact(text: str) -> tuple[str, int]:
    """Return the text with sensitive values masked, and how many were masked."""
    count = 0
    for label, pattern, repl in _PATTERNS:
        text, n = pattern.subn(repl or (lambda _m, label=label: f"[REDACTED:{label}]"), text)
        count += n

    def card(m: re.Match[str]) -> str:
        nonlocal count
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            count += 1
            return "[REDACTED:card]"
        return m.group(0)

    text = _CARD.sub(card, text)
    return text, count


def redact_data(data: Any) -> tuple[Any, int]:
    """Redact every string inside a JSON-like structure (dict keys are left alone)."""
    if isinstance(data, str):
        return redact(data)
    if isinstance(data, dict):
        total = 0
        out = {}
        for key, value in data.items():
            out[key], n = redact_data(value)
            total += n
        return out, total
    if isinstance(data, list | tuple):
        total = 0
        items = []
        for value in data:
            item, n = redact_data(value)
            items.append(item)
            total += n
        return items, total
    return data, 0
