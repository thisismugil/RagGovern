"""Small typed policy language. Fact names are literal dictionary keys."""

from datetime import date
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import AfterValidator, Field, PositiveInt, StringConstraints, model_validator

from ragguard.evaluation.metrics import METRICS
from ragguard.exceptions import ConfigurationError
from ragguard.models import Model, Severity, Status
from ragguard.security.io import load
from ragguard.security.privacy import Privacy

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


def safe_identifier(key: str) -> str:
    if Privacy().matches(key) or key.startswith("sk_"):
        raise ValueError("Sensitive identifier")
    return key


Key = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]{1,90}$"), AfterValidator(safe_identifier)
]
Value = str | int | float | bool
Profile = Literal["development", "staging", "production"]
Role = Literal["generation", "embedding", "reranker", "classifier", "evaluator"]
Track = Literal[
    "models",
    "embedding",
    "retrieval",
    "prompts",
    "dependencies",
    "baseline",
    "policies",
    "inventory",
    "security",
    "risks",
]


class Condition(Model):
    fact: Key | None = None
    op: Literal["eq", "ne", "gte", "lte", "in", "subset", "present", "excludes"] = "eq"
    value: Value | list[Value] | None = None
    all_of: list["Condition"] = Field(default_factory=list)
    any_of: list["Condition"] = Field(default_factory=list)
    negate: "Condition | None" = None

    @model_validator(mode="after")
    def grammar(self) -> Self:
        if sum(map(bool, (self.fact, self.all_of, self.any_of, self.negate))) != 1:
            raise ValueError("Use one expression per node")
        if self.fact is None:
            if self.op != "eq" or self.value is not None:
                raise ValueError("Unexpected group operand")
        elif self.op == "present":
            if self.value is not None:
                raise ValueError("Unexpected value")
        elif self.value is None or (self.op in ("in", "subset", "excludes")) != isinstance(
            self.value, list
        ):
            raise ValueError("Invalid operand")
        elif self.op in ("gte", "lte") and type(self.value) not in (float, int):
            raise ValueError("Numeric threshold required")
        return self

    def keys(self) -> set[str]:
        if self.fact:
            return {self.fact}
        if self.negate:
            return self.negate.keys()
        return {key for child in self.all_of + self.any_of for key in child.keys()}


def combine(items: list[Status], *, any_of: bool = False) -> Status:
    if not items:
        return Status.not_assessed
    order = [Status.passed, Status.failed] if any_of else [Status.failed, Status.passed]
    if Status.error in items:
        return Status.error
    if order[0] in items:
        return order[0]
    return order[1] if all(i == order[1] for i in items) else Status.not_assessed


def equal(a: Any, b: Any) -> bool:
    return isinstance(a, bool) == isinstance(b, bool) and bool(a == b)


def evaluate(node: Condition, facts: dict[str, Any]) -> Status:
    if node.negate:
        result = evaluate(node.negate, facts)
        return {Status.passed: Status.failed, Status.failed: Status.passed}.get(result, result)
    if not node.fact:
        return combine(
            [evaluate(n, facts) for n in node.all_of + node.any_of], any_of=bool(node.any_of)
        )
    x = facts.get(node.fact)
    y: Any = node.value
    if x is None or x == "" or x == []:
        return Status.not_assessed
    if node.fact.startswith(("static.", "security.")):
        if x == "error":
            return Status.error
        if x in ("not_assessed", "skipped", "not_applicable"):
            return Status.not_assessed
    if node.op == "present":
        ok = True
    elif node.op in ("gte", "lte"):
        if type(x) not in (float, int):
            return Status.error
        ok = x >= y if node.op == "gte" else x <= y
    elif node.op in ("subset", "excludes"):
        if not isinstance(x, list):
            return Status.error
        matches = [any(equal(v, t) for t in y) for v in x]
        ok = all(matches) if node.op == "subset" else not any(matches)
    elif node.op == "in":
        ok = any(equal(x, v) for v in y)
    else:
        if isinstance(x, (list, dict)):
            return Status.error
        ok = equal(x, y) == (node.op == "eq")
    return Status.passed if ok else Status.failed


class Control(Model):
    id: Key
    domain: Key
    objective: Name
    requirement: Name
    risks: list[Name] = Field(min_length=1)
    applicability: Condition = Field(
        default_factory=lambda: Condition(fact="system.id", op="present")
    )
    expected: list[Key] = Field(min_length=1)
    procedure: Name
    method: Literal["inspection", "predicate", "combined"]
    frequency_days: PositiveInt = 90
    owner_role: Name
    severity: Severity = Severity.high
    automation: Literal["manual", "automated", "semi-automated"]
    remediation: Name
    test: Condition | None = None
    tracks: list[Track] = Field(default_factory=list)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        expected = {"manual": "inspection", "automated": "predicate", "semi-automated": "combined"}
        if self.method != expected[self.automation] or (self.test is None) != (
            self.automation == "manual"
        ):
            raise ValueError("Method and automation disagree")
        return self


class Catalog(Model):
    version: Literal[1]
    controls: list[Control] = Field(min_length=1)


class System(Model):
    id: Key
    purpose: Name | None = None
    owner: Name | None = None
    business_context: Name | None = None
    environment: Profile | None = None
    user_groups: list[Name] = Field(default_factory=list)
    criticality: Name | None = None
    classifications: list[Name] = Field(default_factory=list)
    geography: list[Name] = Field(default_factory=list)
    dependencies: list[Name] = Field(default_factory=list)
    lifecycle: Name | None = None
    jurisdiction: Name | None = None
    organization_role: Name | None = None
    high_risk: bool | None = None


class ModelEntry(Model):
    role: Role
    identifier: Name | None = None
    provider: Name | None = None
    revision: Name | None = None
    deployment: Name | None = None
    license: Name | None = None
    approved_usage: list[Name] = Field(default_factory=list)
    limitations: list[Name] = Field(default_factory=list)
    evaluations: list[Name] = Field(default_factory=list)
    changes: list[Name] = Field(default_factory=list)


class Sampling(Model):
    population: PositiveInt
    size: PositiveInt
    method: Name

    @model_validator(mode="after")
    def valid(self) -> Self:
        if self.size > self.population:
            raise ValueError("Invalid sample")
        return self


class Submission(Model):
    control: Key
    kind: Key
    path: Path
    observed: date
    phase: Literal["design", "operation", "improvement"]
    decision: Literal["approved", "rejected", "observed"] = "observed"
    reviewer: Name | None = None
    independent_reference: Name | None = None
    sampling: Sampling | None = None

    @model_validator(mode="after")
    def valid(self) -> Self:
        if (self.decision != "observed" or self.independent_reference) and not self.reviewer:
            raise ValueError("Review requires attribution")
        return self


class ExceptionApproval(Model):
    control: Key
    system: Key
    profile: Profile
    justification: Name
    approver: Name
    approved: date
    expires: date

    @model_validator(mode="after")
    def valid(self) -> Self:
        if self.expires <= self.approved:
            raise ValueError("Invalid approval interval")
        return self


class Assignment(Model):
    owner: Name | None = None
    status: Literal["open", "in_progress", "remediated", "accepted"] = "open"
    due: date | None = None
    review: Name | None = None
    severity: Severity | None = None
    frequency_days: PositiveInt | None = None
    evidence: list[Key] = Field(default_factory=list)
    applies_when: Condition | None = None


class Settings(Model):
    approved_models: list[Name] = Field(default_factory=list)
    approved_providers: list[Name] = Field(default_factory=list)
    prohibited: dict[Key, list[Value]] = Field(default_factory=dict)
    thresholds: dict[Key, float] = Field(default_factory=dict)
    max_risk: float | None = Field(default=None, ge=0)
    require_owners: bool = True
    required: list[Key] | None = Field(default=None, min_length=1)
    assignments: dict[Key, Assignment] = Field(default_factory=dict)
    deployment: Condition | None = None
    minimum_observations: PositiveInt = 2
    minimum_evidence: PositiveInt = 1
    weights: dict[Key, Annotated[float, Field(gt=0)]] = Field(default_factory=dict)
    interval_days: int = Field(default=30, ge=1, le=3650)
    retention_days: PositiveInt = 365
    freshness_days: PositiveInt = 90
    minimum_coverage: float = Field(default=0, ge=0, le=1)


class Inputs(Model):
    static: Path | None = None
    scanned_on: date | None = None
    evaluation: Path | None = None
    security: Path | None = None
    risk_register: Path | None = None
    tracked: dict[Track, list[Path]] = Field(default_factory=dict)


class Policy(Model):
    version: Literal[1]
    system: System
    models: list[ModelEntry] = Field(default_factory=list)
    inputs: Inputs = Field(default_factory=Inputs)
    controls: list[Control] = Field(default_factory=list)
    catalogs: list[Path] = Field(default_factory=list)
    profiles: dict[Profile, Settings] = Field(min_length=1)
    evidence: list[Submission] = Field(default_factory=list)
    exceptions: list[ExceptionApproval] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_scope(self) -> Self:
        if bool(self.inputs.static) != bool(self.inputs.scanned_on):
            raise ValueError("Scan date required")
        if any(
            e.system != self.system.id or e.profile not in self.profiles for e in self.exceptions
        ):
            raise ValueError("Exception scope mismatch")
        return self


def catalog() -> Catalog:
    return load(Path(__file__).with_name("catalog.json"), Catalog)


def read_policy(
    path: Path, *, extensions: tuple[Control, ...] = ()
) -> tuple[Policy, list[Control]]:
    policy = load(path, Policy)
    controls = catalog().controls + policy.controls + list(extensions)
    for file in policy.catalogs:
        controls.extend(load(path.parent / file, Catalog).controls)
    ids = {c.id for c in controls}
    refs = {e.control for e in policy.evidence} | {x.control for x in policy.exceptions}
    for settings in policy.profiles.values():
        if settings.thresholds.keys() - METRICS.keys():
            raise ConfigurationError("Unknown evaluation threshold metric.")
        refs.update(settings.assignments)
        refs.update(settings.required or [])
        if settings.weights.keys() - {c.domain for c in controls}:
            raise ConfigurationError("Unknown domain weight.")
    if len(ids) != len(controls) or refs - ids:
        raise ConfigurationError("Duplicate or unknown control ID.")
    return policy, controls
