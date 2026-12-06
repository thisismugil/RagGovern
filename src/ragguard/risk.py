"""Local risk scoring, ownership, treatment and comparison of scoped registers."""

from collections import defaultdict
from datetime import date, datetime
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, model_validator

from .evidence import digest
from .exceptions import ConfigurationError
from .models import Evidence, Model, Severity, Status
from .security.models import Category, Identifier, Record, SecurityReport
from .security.privacy import Privacy

Level = Annotated[int, Field(ge=1, le=5, strict=True)]
Note = Annotated[str, Field(min_length=1, max_length=800), AfterValidator(Privacy().clean)]


class RiskOwner(Model):
    role: Identifier


class ControlReference(Model):
    control: Identifier
    effectiveness_evidence: Identifier | None = None


class Decision(Model):
    approver: Identifier
    reference: Identifier
    rationale: Note
    date: date


class RiskTreatment(Model):
    strategy: Literal["mitigate", "avoid", "transfer", "accept"]
    action: str
    required_evidence: str
    verification: str
    retest: str
    priority: Severity | None = None
    target_date: date | None = None


class Context(Model):
    owner: RiskOwner | None = None
    likelihood: Level | None = None
    impact: Level | None = None
    business_context: Note | None = None
    related_categories: list[Category] = Field(default_factory=list)
    assumptions: list[Note] = Field(default_factory=list)
    controls: list[ControlReference] = Field(default_factory=list)
    residual_likelihood: Level | None = None
    residual_impact: Level | None = None
    residual_approval: Decision | None = None
    acceptance: Decision | None = None
    strategy: Literal["mitigate", "avoid", "transfer", "accept"] | None = None
    target_date: date | None = None
    status: Literal["open", "in_progress", "accepted"] = "open"

    @model_validator(mode="after")
    def justified(self) -> Self:
        if (self.likelihood is not None or self.impact is not None) and not self.business_context:
            raise ValueError("organizational ratings require business context")
        if (self.residual_likelihood is None) != (self.residual_impact is None):
            raise ValueError("both residual ratings required")
        if self.residual_likelihood is not None and (
            self.likelihood is None
            or self.impact is None
            or not (self.residual_approval or any(c.effectiveness_evidence for c in self.controls))
        ):
            raise ValueError("residual rating requires inherent ratings and evidence or approval")
        if self.status == "accepted" or self.strategy == "accept" or self.acceptance:
            if not (
                self.status == "accepted"
                and self.strategy == "accept"
                and self.acceptance
                and self.owner
            ):
                raise ValueError("acceptance requires owner, decision and accepted status")
        return self


class Matrix(Model):
    likelihood_labels: tuple[Note, Note, Note, Note, Note] = (
        "rare",
        "unlikely",
        "possible",
        "likely",
        "almost certain",
    )
    impact_labels: tuple[Note, Note, Note, Note, Note] = (
        "minimal",
        "minor",
        "moderate",
        "major",
        "severe",
    )
    weights: dict[Category, Annotated[float, Field(gt=0, le=10)]] = Field(default_factory=dict)
    boundaries: tuple[float, float, float] = (5, 10, 17)
    appetite: float = Field(default=9, ge=0)
    escalation: float = Field(default=17, gt=0)

    @model_validator(mode="after")
    def ordered(self) -> Self:
        lo, mid, hi = self.boundaries
        if not 0 < lo < mid < hi or self.escalation < self.appetite:
            raise ValueError("unordered risk policy")
        return self


class RiskPolicy(Model):
    version: Literal[1] = 1
    matrix: Matrix = Field(default_factory=Matrix)
    entries: dict[str, Context] = Field(default_factory=dict)
    closures: dict[str, Decision] = Field(default_factory=dict)
    fail_on: Literal["escalation", "appetite", "none"] = "escalation"
    fail_on_unknown: bool = False


class Rating(Model):
    likelihood: Level
    impact: Level
    weight: float
    score: float
    priority: Severity
    above_appetite: bool
    escalate: bool


class RiskAssessment(Model):
    likelihood: Level | None
    impact: Level | None
    inherent: Rating | None
    residual: Rating | None
    provisional: bool
    needed_from_owner: list[str]
    business_context: str | None
    related_categories: list[Category]
    assumptions: list[str]
    residual_approval: Decision | None


class Risk(Model):
    id: str
    category: Category
    component: str
    description: str
    triggering_findings: list[str]
    consequences: list[str]
    observed: list[str]
    evidence: list[Evidence]
    assessment: RiskAssessment
    framework_references: list[str]
    existing_controls: list[ControlReference]
    treatment: RiskTreatment
    owner: RiskOwner | None
    status: Literal["open", "in_progress", "accepted"]
    acceptance: Decision | None


class RiskRegister(Model):
    version: Literal[1] = 1
    evidence_timestamp: datetime
    scope: str
    coverage: str
    matrix: Matrix
    risks: list[Risk]
    closures: dict[str, Decision]
    incomplete: bool
    policy_violations: list[str]


def rating(
    likelihood: Level | None, impact: Level | None, category: Category, matrix: Matrix
) -> Rating | None:
    if likelihood is None or impact is None:
        return None
    weight = matrix.weights.get(category, 1.0)
    value = round(likelihood * impact * weight, 6)
    level = sum(value >= limit for limit in matrix.boundaries)
    return Rating(
        likelihood=likelihood,
        impact=impact,
        weight=weight,
        score=value,
        priority=list(Severity)[level],
        above_appetite=value > matrix.appetite,
        escalate=value >= matrix.escalation,
    )


def assess(report: SecurityReport, policy: RiskPolicy) -> RiskRegister:
    groups: dict[str, list[Record]] = defaultdict(list)
    for f in report.records:
        if f.status != Status.failed:
            continue
        family = {
            "PR": "data-exposure",
            "SG001": "data-exposure",
            "RG009": "data-exposure",
            "RT.disclosure": "data-exposure",
            "RT.secret_leakage": "data-exposure",
        }.get(f.rule.split(".")[0] if f.rule.startswith("PR.") else f.rule, f.source + "." + f.rule)
        key = "risk-" + digest(report.scope, f.category.value, f.component, family)[:24]
        groups[key].append(f)
    risks = []
    violations = []
    for key, items in sorted(groups.items()):
        facts = sorted({f.id: f for f in items}.values(), key=lambda f: f.id)
        first = facts[0]
        ctx = policy.entries.get(key, Context())
        inherent = rating(ctx.likelihood, ctx.impact, first.category, policy.matrix)
        residual = rating(
            ctx.residual_likelihood, ctx.residual_impact, first.category, policy.matrix
        )
        effective = residual or inherent
        strategy = ctx.strategy or (
            "transfer"
            if first.category == Category.dependency
            else "avoid"
            if first.rule == "SG003"
            else "mitigate"
        )
        action = {
            "mitigate": first.remediation,
            "avoid": "Remove or disable the affected operation and verify its replacement.",
            "transfer": "Assign supplier remediation and verify the updated dependency.",
            "accept": "Review the recorded exception and revisit it on the target date.",
        }[strategy]
        provisional = inherent is None or bool(ctx.assumptions or ctx.residual_approval)
        if (
            policy.fail_on_unknown
            and provisional
            or effective
            and ctx.status != "accepted"
            and (
                (policy.fail_on == "escalation" and effective.escalate)
                or (policy.fail_on == "appetite" and effective.above_appetite)
            )
        ):
            violations.append(key)
        risks.append(
            Risk(
                id=key,
                category=first.category,
                component=first.component,
                description=first.consequence,
                triggering_findings=[f.id for f in facts],
                consequences=sorted({f.consequence for f in facts}),
                observed=sorted({f.source + " " + f.rule + ": " + f.observation for f in facts}),
                evidence=[f.evidence for f in facts],
                assessment=RiskAssessment(
                    likelihood=ctx.likelihood,
                    impact=ctx.impact,
                    inherent=inherent,
                    residual=residual,
                    provisional=provisional,
                    needed_from_owner=[
                        field
                        for field in ("likelihood", "impact", "owner")
                        if getattr(ctx, field) is None
                    ],
                    business_context=ctx.business_context,
                    related_categories=ctx.related_categories,
                    assumptions=ctx.assumptions,
                    residual_approval=ctx.residual_approval,
                ),
                framework_references=sorted({ref for f in facts for ref in f.references}),
                existing_controls=ctx.controls,
                treatment=RiskTreatment(
                    strategy=strategy,
                    action=action,
                    required_evidence="Owner assessment and a scoped control-effectiveness record.",
                    verification="Review the cited locations or observations with the risk owner.",
                    retest="Repeat "
                    + first.rule
                    + " under the same scope and document the resulting evidence.",
                    priority=effective.priority if effective else None,
                    target_date=ctx.target_date,
                ),
                owner=ctx.owner,
                status=ctx.status,
                acceptance=ctx.acceptance,
            )
        )
    if set(groups) & policy.closures.keys():
        raise ConfigurationError("Closure conflicts with a currently observed finding.")
    incomplete = bool(
        report.diagnostics
        or any(
            r.status in {Status.error, Status.not_assessed, Status.skipped} for r in report.records
        )
    )
    if incomplete and policy.fail_on_unknown:
        violations.append("coverage")
    return RiskRegister(
        evidence_timestamp=report.assessed_at,
        scope=report.scope,
        coverage=report.coverage,
        matrix=policy.matrix,
        risks=risks,
        closures=policy.closures,
        incomplete=incomplete,
        policy_violations=violations,
    )


class Difference(Model):
    comparable: bool
    warnings: list[str]
    introduced: list[str]
    resolved: list[str]
    unverified_absence: list[str]
    changed: list[str]
    unresolved_high: list[str]


def compare(old: RiskRegister, new: RiskRegister) -> Difference:
    if old.scope != new.scope:
        raise ConfigurationError("Registers refer to different projects.")
    before = {r.id: r for r in old.risks}
    after = {r.id: r for r in new.risks}
    warnings = []
    if old.matrix != new.matrix:
        warnings.append("Risk scoring policy changed.")
    if old.coverage != new.coverage:
        warnings.append("Evidence sources, selection or discovery policy changed.")
    absent = before.keys() - after.keys()
    resolved = absent & new.closures.keys() if old.coverage == new.coverage else set()
    pending = after | {key: before[key] for key in absent - resolved}
    return Difference(
        comparable=not warnings,
        warnings=warnings,
        introduced=sorted(after.keys() - before.keys()),
        resolved=sorted(resolved),
        unverified_absence=sorted(absent - resolved),
        changed=sorted(k for k in before.keys() & after.keys() if before[k] != after[k]),
        unresolved_high=sorted(
            k
            for k, r in pending.items()
            if r.status != "accepted" and r.treatment.priority in {Severity.high, Severity.critical}
        ),
    )
