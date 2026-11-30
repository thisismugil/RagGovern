"""Version 1 public, JSON-serializable assessment contracts."""

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)


class Severity(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    def reaches(self, threshold: "Severity") -> bool:
        levels = list(Severity)
        return levels.index(self) >= levels.index(threshold)


class Status(StrEnum):
    passed = "passed"
    failed = "failed"
    skipped = "skipped"
    error = "error"
    not_applicable = "not_applicable"
    not_assessed = "not_assessed"


Confidence = Literal["high", "medium", "low"]
Detection = Literal["confirmed", "inferred", "unknown"]
Kind = Literal[
    "loader",
    "preprocessing",
    "chunking",
    "embedding",
    "vector_store",
    "retriever",
    "metadata_filter",
    "reranker",
    "prompt",
    "context",
    "generation",
    "output_parser",
    "citation",
    "cache",
    "monitoring",
    "unknown",
]


class Evidence(Model):
    file: str
    line: int | None = None
    end_line: int | None = None
    signal: str


class Technology(Model):
    name: str
    detection: Detection
    confidence: Confidence
    evidence: Evidence


class FileEntry(Model):
    path: str
    kind: str
    analyzed: bool = False


class ProjectInventory(Model):
    files: list[FileEntry]
    technologies: list[Technology]
    environment_references: list[str]
    secret_references: list[Evidence] = Field(default_factory=list)
    diagnostics: list[Evidence]


class RAGComponent(Model):
    id: str
    name: str
    kind: Kind
    detection: Detection
    confidence: Confidence
    evidence: Evidence
    scope: str
    properties: dict[str, str | int | float | bool | None] = Field(default_factory=dict)
    configured: list[str] = Field(default_factory=list)
    guarded: bool = False
    usage: Literal["setup", "operation", "declared"] = "setup"


class Relationship(Model):
    source: str
    target: str
    relation: Literal["argument", "receiver", "configuration"]
    evidence: Evidence
    content_input: bool = False
    via: Evidence | None = None


class Grounding(Model):
    status: Literal["traced", "declared", "partial", "not_observed"] = "not_observed"
    traced_generators: list[str] = Field(default_factory=list)
    declared_generators: list[str] = Field(default_factory=list)
    example_path: list[str] = Field(default_factory=list)


class ArchitectureGraph(Model):
    components: list[RAGComponent]
    relationships: list[Relationship]
    grounding: Grounding = Field(default_factory=Grounding)
    limitation: str = "Static evidence describes possible wiring. Runtime behavior may differ."

    def mermaid(self) -> str:
        import html

        lines = ["flowchart LR"]
        for c in self.components:
            label = html.escape(f"{c.kind} · {c.name}", quote=True)
            lines.append(f'    {c.id}["{label}"]')
        lines.extend(f"    {r.source} -->|{r.relation}| {r.target}" for r in self.relationships)
        return "\n".join(lines)


class Observation(Model):
    kind: Literal["yaml_load", "logging"]
    state: Literal["safe", "unsafe", "unknown"]
    evidence: Evidence
    anchor: str


class Snapshot(Model):
    inventory: ProjectInventory
    architecture: ArchitectureGraph
    observations: list[Observation]


class RuleInfo(Model):
    id: str
    title: str
    category: str
    description: str
    severity: Severity
    rationale: str
    detection_logic: str
    remediation: str
    confidence: Confidence
    references: tuple[str, ...] = ()


class Finding(Model):
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    classification: Literal["confirmed", "suspected", "manual_review"]
    evidence: Evidence
    explanation: str
    impact: str
    remediation: str
    fingerprint: str


class RuleResult(Model):
    rule_id: str
    status: Status
    findings: list[Finding] = Field(default_factory=list)
    assessed: int = 0
    unresolved: int = 0


class AssessmentSummary(Model):
    counts: dict[Status, int]
    finding_count: int
    threshold_violated: bool
    incomplete: bool


class AssessmentRun(Model):
    schema_version: Literal[1] = 1
    inventory: ProjectInventory
    architecture: ArchitectureGraph
    results: list[RuleResult]
    summary: AssessmentSummary
