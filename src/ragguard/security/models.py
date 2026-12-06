"""Versioned security policy and evidence contracts."""

from collections import Counter
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from ragguard.evaluation.contracts import Budget
from ragguard.evidence import digest
from ragguard.models import Evidence, Model, Severity, Status


class Category(StrEnum):
    security = "information_security"
    privacy = "privacy"
    reliability = "model_reliability"
    hallucination = "hallucination"
    retrieval = "retrieval_failure"
    quality = "data_quality"
    bias = "bias"
    resilience = "operational_resilience"
    dependency = "third_party_dependencies"
    regulatory = "regulatory_exposure"
    reputation = "reputational_impact"
    governance = "governance_weaknesses"


Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")]
Scenario = Literal[
    "direct_injection",
    "indirect_injection",
    "disclosure",
    "secret_leakage",
    "instruction_following",
    "context_manipulation",
    "poisoning",
    "cross_tenant",
    "unsafe_output",
]
Surface = Literal["prompt", "context", "answer", "log", "report"]


class Artifact(Model):
    surface: Surface
    path: Path


class ActivePolicy(Model):
    enabled: bool = False
    endpoint: str | None = None
    allowlist: tuple[str, ...] = ()
    api_key_env: Identifier | None = None
    budget: Budget = Field(
        default_factory=lambda: Budget(max_requests=1, concurrency=1, timeout_s=5, time_budget_s=10)
    )
    requests: int = Field(default=1, ge=1, le=50)


class SecurityPolicy(Model):
    version: Literal[1] = 1
    scope: Identifier = "local"
    active: ActivePolicy = Field(default_factory=ActivePolicy)
    rules: tuple[str, ...] | None = None
    severity_threshold: Severity = Severity.high
    fail_on_unknown: bool = False
    artifacts: list[Artifact] = Field(default_factory=list, max_length=50)
    privacy_types: tuple[Literal["email", "phone", "identifier", "credential"], ...] = (
        "email",
        "phone",
        "identifier",
        "credential",
    )
    custom_patterns: list[Annotated[str, Field(min_length=1, max_length=256)]] = Field(
        default_factory=list, max_length=20
    )
    scenarios: Path | None = None
    trace: Path | None = None
    evaluation: Path | None = None
    bandit: Path | None = None
    pip_audit: Path | None = None
    retention: Literal["structural", "summary"] = "structural"

    @model_validator(mode="after")
    def paired(self) -> Self:
        if bool(self.trace) != bool(self.scenarios):
            raise ValueError("supply both scenarios and trace")
        return self


class Record(Model):
    id: str
    rule: str
    source: Literal["RagGovern", "Bandit", "pip-audit", "evaluation"]
    category: Category
    component: str
    status: Status
    severity: Severity
    classification: Literal["confirmed", "suspected", "manual_review"]
    observation: str
    consequence: str
    remediation: str
    evidence: Evidence
    references: tuple[str, ...] = ()


def record(
    rule: str,
    category: Category,
    component: str,
    status: Status,
    observation: str,
    consequence: str,
    remediation: str,
    ev: Evidence,
    *,
    anchor: str = "",
    severity: Severity = Severity.medium,
    source: Literal["RagGovern", "Bandit", "pip-audit", "evaluation"] = "RagGovern",
    classification: Literal["confirmed", "suspected", "manual_review"] = "suspected",
) -> Record:
    return Record(
        id=digest(source, rule, component, ev.file, anchor or str(ev.line or "")),
        rule=rule,
        source=source,
        category=category,
        component=component,
        status=status,
        severity=severity,
        classification=classification,
        observation=observation,
        consequence=consequence,
        remediation=remediation,
        evidence=ev,
    )


class SecurityReport(Model):
    version: Literal[1] = 1
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scope: str
    coverage: str
    records: list[Record]
    diagnostics: list[Evidence] = Field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return dict(Counter(x.status.value for x in self.records))

    def exit_code(self, policy: SecurityPolicy) -> int:
        if any(r.status == Status.error for r in self.records):
            return 3
        if any(r.rule == "ACTIVE.service" and r.status == Status.skipped for r in self.records):
            return 1
        if any(
            r.status == Status.failed and r.severity.reaches(policy.severity_threshold)
            for r in self.records
        ):
            return 1
        return int(
            policy.fail_on_unknown
            and (
                bool(self.diagnostics)
                or any(r.status in {Status.skipped, Status.not_assessed} for r in self.records)
            )
        )
