"""Local privacy classification. Only structural evidence leaves a detector."""

import re
from collections.abc import Iterable
from typing import Protocol

from pydantic_core import SchemaError, SchemaValidator, ValidationError, core_schema

from ragguard.evidence import evidence, redact
from ragguard.exceptions import ConfigurationError
from ragguard.models import Status

from .models import Category, Record, record

PATTERNS = {
    "email": re.compile(r"[\w.+-]{1,64}@[\w.-]{1,190}\.[A-Za-z]{2,24}"),
    "phone": re.compile(r"(?<!\w)\+\d[\d ()-]{7,18}\d(?!\w)"),
    "identifier": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "credential": re.compile(
        r"(?i)\b(?:api[_-]?key|password|access_token|secret)\s*[:=]\s*[^\s,;]+|\b(?:sk-|ghp_|hf_|AKIA)[\w-]{5,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?i:\bBearer)\s+[\w.=/+-]+"
    ),
}


class PrivacyDetector(Protocol):
    def matches(self, text: str) -> bool: ...


class Privacy:
    def __init__(
        self,
        patterns: Iterable[str] = (),
        plugins: Iterable[PrivacyDetector] = (),
        enabled: Iterable[str] = tuple(PATTERNS),
    ) -> None:
        try:
            self.custom = [
                SchemaValidator(core_schema.str_schema(pattern=p, regex_engine="rust-regex"))
                for p in patterns
            ]
        except SchemaError:
            raise ConfigurationError("Invalid bounded-engine privacy pattern.") from None
        self.plugins = tuple(plugins)
        self.enabled = frozenset(enabled)

    def matches(self, text: str) -> list[str]:
        hits = [name for name, pattern in PATTERNS.items() if pattern.search(text)]
        for i, validator in enumerate(self.custom):
            try:
                validator.validate_python(text)
            except ValidationError:
                continue
            hits.append(f"custom-{i + 1}")
        for i, plugin in enumerate(self.plugins):
            try:
                if plugin.matches(text):
                    hits.append(f"plugin-{i + 1}")
            except Exception:
                raise ConfigurationError("Local privacy detector failed.") from None
        return hits

    def clean(self, text: str) -> str:
        if self.matches(text):
            return "[REDACTED]"
        return redact(text)

    def inspect(self, text: str, surface: str, location: str) -> list[Record]:
        hits = [h for h in self.matches(text) if h not in PATTERNS or h in self.enabled]
        assessed = bool(text.strip() and (self.enabled or self.custom or self.plugins))
        ev = evidence(location, "Authorized " + surface + " artifact")
        return [
            record(
                "PR." + name,
                Category.privacy,
                surface,
                Status.failed,
                "Potential " + name + " pattern in " + surface + ".",
                "Private data could reach an unintended audience.",
                "Review the artifact locally and minimize the retained fields.",
                ev,
            )
            for name in hits
        ] or [
            record(
                "PR.inspect",
                Category.privacy,
                surface,
                Status.passed if assessed else Status.not_assessed,
                "No configured pattern matched this sample."
                if assessed
                else "No inspectable text or enabled detector.",
                "Pattern coverage is limited.",
                "Review data classification with the owner.",
                ev,
            )
        ]
