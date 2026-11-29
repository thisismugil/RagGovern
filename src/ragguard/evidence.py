"""Only structural evidence crosses the scanner boundary."""

import hashlib
import re
from pathlib import PurePath

from .models import Evidence

_SECRET = re.compile(
    r"(?:sk[-_](?:proj-)?|gh[pousr]_|github_pat_|hf_|xox[baprs]-|AKIA|AIza)[\w-]{4,}"
    r"|(?i:https?|postgres(?:ql)?)://\S+"
    r"""|(?i:password|api[_-]?key|secret|access[_-]?token)\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)"""
    r"|(?i:Bearer)\s+[\w.=/+-]+"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
)


def redact(text: str) -> str:
    text = _SECRET.sub("[REDACTED]", text)
    return "".join(ch if ch.isprintable() else "?" for ch in text)


def identifier(text: str) -> str:
    return redact(text)[:160]


def credential_field(name: str) -> str | None:
    """Return only a recognized credential category, never arbitrary key content."""
    for category in (
        "api_key",
        "apikey",
        "password",
        "access_token",
        "auth_token",
        "secret",
        "private_key",
    ):
        if name.casefold() == category or name.casefold().endswith("_" + category):
            return category
    return None


def model_name(value: str) -> str:
    if re.fullmatch(r"[\w.-]+(?:/[\w.-]+)?", value, re.ASCII) and len(value) <= 100:
        return identifier(value)
    return "[REDACTED]"


def evidence(file: str, signal: str, line: int | None = None, end: int | None = None) -> Evidence:
    return Evidence(
        file=redact(PurePath(file).as_posix()),
        signal=redact(signal),
        line=line,
        end_line=end or line,
    )


def digest(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "backslashreplace")).hexdigest()
