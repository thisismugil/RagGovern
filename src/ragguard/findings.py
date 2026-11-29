from typing import Literal

from .config import RuleOverride
from .evidence import digest, redact
from .models import Evidence, Finding, RuleInfo

Classification = Literal["confirmed", "suspected", "manual_review"]


def finding(
    info: RuleInfo,
    override: RuleOverride,
    ev: Evidence,
    anchor: str,
    explanation: str,
    classification: Classification,
) -> Finding:
    return Finding(
        rule_id=info.id,
        title=info.title,
        severity=override.severity or info.severity,
        confidence="low" if classification == "manual_review" else info.confidence,
        classification=classification,
        evidence=ev,
        explanation=redact(explanation),
        impact=info.rationale,
        remediation=info.remediation,
        fingerprint=digest(info.id, ev.file, anchor),
    )
