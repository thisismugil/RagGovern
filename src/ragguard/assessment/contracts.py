"""Versioned, provider-neutral assessment and remediation contracts."""

from datetime import date, datetime
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from ragguard.evaluation import EvaluationReport
from ragguard.governance import Report
from ragguard.governance.policy import Key, Profile
from ragguard.models import AssessmentRun, Model, Severity, Status
from ragguard.risk import RiskRegister
from ragguard.security import SecurityReport

Engine = Literal["static", "evaluation", "security", "risk", "governance"]
Preset = Literal[
    "development",
    "pre-production",
    "production-readiness",
    "security-assessment",
    "governance-review",
    "comprehensive-assurance",
]
Domain = Literal[
    "architecture",
    "retrieval",
    "generation",
    "security",
    "privacy",
    "reliability",
    "governance",
    "evidence",
]
Weight = Annotated[float, Field(gt=0, le=100)]


class Priorities(Model):
    severity: Weight = 4
    control: Weight = 2
    exposure: Weight = 3
    effort: Weight = 1
    impact: Weight = 2
    immediate: int = 15
    short_term: int = 8
    appetite: Severity = Severity.high

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if self.immediate <= self.short_term:
            raise ValueError("Incorrect priority order")
        return self


class Workflow(Model):
    version: Literal[1] = 1
    profile: Preset = "development"
    project_id: Key | None = None
    engines: list[Engine] | None = Field(default=None, min_length=1)
    suite: Path | None = None
    baseline: Path | None = None
    security: Path | None = None
    risk: Path | None = None
    governance: Path | None = None
    governance_profile: Profile = "production"
    scan_config: Path | None = None
    tracking: Path | None = None
    plugins: list[Key] = Field(default_factory=list)
    time_budget_s: float = Field(default=300, gt=0, le=86400)
    concurrency: int = Field(default=1, ge=1, le=16)
    weights: dict[Domain, Weight] = Field(default_factory=dict)
    minimum: dict[Domain, Annotated[float, Field(ge=0, le=100)]] = Field(default_factory=dict)
    required_controls: list[Key] = Field(default_factory=list)
    priorities: Priorities = Field(default_factory=Priorities)
    correlations: dict[Key, list[Key]] = Field(
        default_factory=lambda: {
            "retrieval-quality": [
                "recall_at_k",
                "precision_at_k",
                "RG005",
                "RG012",
                "token_f1",
                "GEN01",
            ],
            "access": ["SG009", "RET01", "RT.cross_tenant"],
            "data-protection": ["RG009", "PRI01", "SG001"],
        }
    )
    fail_static: Severity | None = None

    @model_validator(mode="after")
    def valid(self) -> Self:
        if self.baseline and not self.suite:
            raise ValueError("Baseline requires suite")
        return self


class Issue(Model):
    id: str
    engine: Engine
    rule: str
    component: str
    issue: str
    severity: Severity
    impact: str
    fix: str
    evidence: list[str]
    risks: list[str] = Field(default_factory=list)
    controls: list[str] = Field(default_factory=list)
    mandatory: bool = False
    line: int | None = None
    file: str | None = None


class Update(Model):
    status: Literal["open", "in_progress", "claimed_fixed", "accepted"] = "open"
    owner: str | None = None
    target: date | None = None


class Tracking(Model):
    version: Literal[1] = 1
    scope: str
    items: dict[str, Update]


class Action(Model):
    id: str
    issue: str
    component: str
    evidence: list[str]
    findings: list[str]
    risks: list[str]
    controls: list[str]
    hypothesis: str
    technical_impact: str
    business_impact: str
    remediation: str
    guidance: str
    benefit: str
    effort: Literal["small", "medium", "large"]
    priority: float
    horizon: Literal["immediate", "short_term", "long_term"]
    mandatory: bool
    dependencies: list[str]
    role: str
    required_evidence: str
    retest: str
    tracking: Update
    advisory: str | None = None
    suggested_priority: Literal["urgent", "planned", "investigate"] | None = None
    review_diff: str | None = None


class Plan(Model):
    version: Literal[1] = 1
    scope: str
    actions: list[Action]
    pending_retest: list[str]

    def tracker(self) -> Tracking:
        return Tracking(scope=self.scope, items={a.id: a.tracking for a in self.actions})


class Score(Model):
    value: float | None
    measured: int
    unknown: int
    excluded: int = 0
    weight: float


class Readiness(Model):
    outcome: Literal[
        "meets_configured_gates", "does_not_meet_configured_gates", "insufficient_evidence"
    ]
    failed: list[str]
    missing: list[str]
    scores: dict[str, Score]
    aggregate: float | None
    domain_coverage: float


class Results(Model):
    static: AssessmentRun | None = None
    evaluation: EvaluationReport | None = None
    security: SecurityReport | None = None
    risk: RiskRegister | None = None
    governance: Report | None = None


class Assessment(Model):
    version: Literal[1] = 1
    run_id: str
    package_version: str
    timestamp: datetime
    duration_s: float
    profile: Preset
    scope: str
    engines: dict[str, Status]
    diagnostics: dict[str, str]
    results: Results
    issues: list[Issue]
    correlations: dict[str, list[str]]
    readiness: Readiness
    plan: Plan
    checks: dict[str, Status]
    policy_hash: str
    limitations: list[str]

    def verify_evidence(self) -> bool:
        """Bind Stage 4 in-memory references to the original engine payloads."""
        from ragguard.evaluation.data import fingerprint

        gov = self.results.governance
        if not gov or not gov.manifest.verify():
            return False
        hashes = {
            "run." + ("register" if key == "risk" else key): fingerprint(
                value.model_dump(mode="json")
            )
            for key, value in self.results
            if value is not None and key != "governance"
        }
        return all(
            hashes.get(row.source) == row.content_hash
            for row in gov.manifest.records
            if row.source.startswith("run.")
        )

    def exit_code(self) -> int:
        if Status.error in self.engines.values():
            return 3
        return int(self.readiness.outcome != "meets_configured_gates")


class Difference(Model):
    version: Literal[1] = 1
    compatible: bool
    warnings: list[str]
    new: list[str]
    recurring: list[str]
    verified_clear: list[str]
    unverified: list[str]
    deltas: dict[str, float]
    regressions: list[str]
    reassess: dict[str, list[str]]
