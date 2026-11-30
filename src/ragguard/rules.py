"""Deterministic checks over structural evidence. Thresholds are policy choices."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Literal

from .adapters import Rule
from .config import RuleOverride, Settings
from .exceptions import ConfigurationError
from .findings import Classification, finding
from .models import (
    Confidence,
    Evidence,
    RAGComponent,
    RuleInfo,
    RuleResult,
    Severity,
    Snapshot,
    Status,
)


@dataclass(frozen=True)
class Check:
    evidence: Evidence
    anchor: str
    outcome: Literal["pass", "issue", "unknown"]
    detail: str = ""
    classification: Classification = "suspected"


def check(
    c: RAGComponent,
    outcome: Literal["pass", "issue", "unknown"],
    detail: str = "",
    classification: Classification = "suspected",
) -> Check:
    return Check(c.evidence, c.id, outcome, detail, classification)


def configured(c: RAGComponent, key: str) -> bool:
    return key in c.configured or "dynamic_options" in c.configured


def numeric(c: RAGComponent, key: str) -> float | None:
    val = c.properties.get(key)
    return val if type(val) in (int, float) and isinstance(val, (int, float)) else None


def timeout_retry(key: str) -> Callable[[Snapshot, int], Iterable[Check]]:
    def inspect(s: Snapshot, limit: int) -> Iterable[Check]:
        for c in s.architecture.components:
            if c.kind in {"generation", "embedding"}:
                value = numeric(c, key)
                if value is not None:
                    yield check(c, "pass" if value > 0 else "issue", f"{key} is {value}.")
                elif key in c.properties or not configured(c, key):
                    yield check(c, "issue", f"No positive {key} is visible at this declaration.")
                else:
                    yield check(c, "unknown")

    return inspect


def context(s: Snapshot, limit: int) -> Iterable[Check]:
    for c in s.architecture.components:
        if c.kind in {"context", "generation"}:
            size = numeric(c, "context_size")
            if size is None:
                yield check(c, "unknown")
            else:
                yield check(
                    c,
                    "issue" if size > limit else "pass",
                    f"Context budget {size} tokens, policy limit {limit}.",
                )


def chunking(s: Snapshot, limit: int) -> Iterable[Check]:
    for c in s.architecture.components:
        if c.kind == "chunking":
            size, overlap = numeric(c, "chunk_size"), numeric(c, "chunk_overlap")
            if size is not None and (size <= 0 or size > limit):
                yield check(
                    c, "issue", f"Chunk size {size} is outside the configured range 1–{limit}."
                )
            elif overlap is not None and (overlap < 0 or size is not None and overlap >= size):
                yield check(
                    c, "issue", f"Chunk overlap {overlap} is negative or at least the chunk size."
                )
            else:
                yield check(c, "unknown" if size is None or overlap is None else "pass")


def retrieval(s: Snapshot, limit: int) -> Iterable[Check]:
    for c in s.architecture.components:
        if c.kind == "retriever":
            k = numeric(c, "top_k")
            if k is not None:
                yield check(
                    c,
                    "pass" if 0 < k <= limit else "issue",
                    f"Retrieval count {k}, policy range 1–{limit}.",
                )
            elif "top_k" in c.properties or not configured(c, "top_k"):
                yield check(
                    c,
                    "issue",
                    "No finite retrieval bound is visible here. Verify backend defaults.",
                    "manual_review",
                )
            else:
                yield check(c, "unknown")


def models(s: Snapshot, limit: int) -> Iterable[Check]:
    for c in s.architecture.components:
        if c.kind in {"embedding", "generation"} and c.scope != "<configuration>":
            if isinstance(c.properties.get("model", c.properties.get("embedding_model")), str):
                yield check(
                    c, "issue", "Model identifier resolves to a source literal.", "confirmed"
                )
            else:
                yield check(c, "unknown")


def observed(kind: Literal["yaml_load", "logging"]) -> Callable[[Snapshot, int], Iterable[Check]]:
    def inspect(s: Snapshot, limit: int) -> Iterable[Check]:
        for o in s.observations:
            if o.kind == kind:
                if o.state == "safe":
                    yield Check(o.evidence, o.anchor, "pass")
                elif o.state == "unsafe":
                    yield Check(
                        o.evidence,
                        o.anchor,
                        "issue",
                        "Unsafe YAML loader selected."
                        if kind == "yaml_load"
                        else "Log arguments may expose credentials, retrieved content or prompt data.",
                        "confirmed" if kind == "yaml_load" else "suspected",
                    )
                elif kind == "yaml_load":
                    yield Check(
                        o.evidence,
                        o.anchor,
                        "issue",
                        "Loader safety is unresolved at this call.",
                        "manual_review",
                    )
                else:
                    yield Check(o.evidence, o.anchor, "unknown")

    return inspect


def guarded(s: Snapshot, limit: int) -> Iterable[Check]:
    for c in s.architecture.components:
        if c.kind in {"retriever", "generation"} and c.scope != "<configuration>":
            yield check(
                c,
                "pass" if c.guarded else "issue",
                "No enclosing try/except is visible. Check the caller's failure policy.",
                "manual_review",
            )


def citations(s: Snapshot, limit: int) -> Iterable[Check]:
    cited = {(c.evidence.file, c.scope) for c in s.architecture.components if c.kind == "citation"}
    for c in s.architecture.components:
        if c.kind == "generation" and c.scope != "<configuration>":
            yield check(
                c,
                "pass" if (c.evidence.file, c.scope) in cited else "issue",
                "No recognized citation mechanism appears in this scope.",
                "manual_review",
            )


def explicit(s: Snapshot, limit: int) -> Iterable[Check]:
    for c in s.architecture.components:
        if c.kind in {"generation", "embedding", "retriever"}:
            keys = (
                {"top_k", "similarity_threshold"}
                if c.kind == "retriever"
                else {"model", "embedding_model"}
            )
            if any(c.properties.get(key) is not None for key in keys):
                yield check(c, "pass")
            elif (
                keys.intersection(c.configured) - c.properties.keys()
            ) or "dynamic_options" in c.configured:
                yield check(c, "unknown")
            else:
                yield check(
                    c,
                    "issue",
                    "This declaration omits an explicit "
                    + ("retrieval setting." if c.kind == "retriever" else "model identifier."),
                )


def grounding(s: Snapshot, limit: int) -> Iterable[Check]:
    components = s.architecture.components
    if not any(c.kind == "retriever" for c in components):
        return
    linked = set(s.architecture.grounding.traced_generators)
    for c in components:
        if c.kind != "generation":
            continue
        if c.id in linked:
            yield check(c, "pass")
        elif c.usage == "operation":
            yield check(
                c,
                "issue",
                "Retrieval is present, but retrieved content could not be traced to this generation input.",
                "manual_review",
            )
        else:
            yield check(c, "unknown")


@dataclass(frozen=True)
class StaticRule:
    info: RuleInfo
    detector: Callable[[Snapshot, int], Iterable[Check]]
    default_limit: int = 0
    requires_python: bool = False

    def evaluate(self, snapshot: Snapshot, override: RuleOverride) -> RuleResult:
        checks = list(self.detector(snapshot, override.limit or self.default_limit))
        findings = [
            finding(self.info, override, c.evidence, c.anchor, c.detail, c.classification)
            for c in checks
            if c.outcome == "issue"
        ]
        unresolved = sum(c.outcome == "unknown" for c in checks)
        partial = bool(
            snapshot.inventory.diagnostics
            or any(c.kind == "unknown" for c in snapshot.architecture.components)
            or self.requires_python
            and not any(f.kind == "python" for f in snapshot.inventory.files)
        )
        if findings:
            status = Status.failed
        elif unresolved or partial or not snapshot.inventory.files:
            status = Status.not_assessed
        elif checks:
            status = Status.passed
        elif snapshot.architecture.components or snapshot.observations:
            status = Status.not_applicable
        else:
            status = Status.not_assessed
        return RuleResult(
            rule_id=self.info.id,
            status=status,
            assessed=len(checks) - unresolved,
            unresolved=unresolved,
            findings=findings,
        )


def builtin_rules() -> tuple[StaticRule, ...]:
    def rule(
        id: str,
        title: str,
        category: str,
        severity: Severity,
        confidence: Confidence,
        description: str,
        logic: str,
        impact: str,
        fix: str,
        detector: Callable[[Snapshot, int], Iterable[Check]],
        limit: int = 0,
        refs: tuple[str, ...] = (),
        requires_python: bool = False,
    ) -> StaticRule:
        return StaticRule(
            RuleInfo(
                id=id,
                title=title,
                category=category,
                severity=severity,
                confidence=confidence,
                description=description,
                detection_logic=logic,
                rationale=impact,
                remediation=fix,
                references=refs,
            ),
            detector,
            limit,
            requires_python,
        )

    return (
        rule(
            "RG001",
            "Missing timeout",
            "reliability",
            Severity.medium,
            "medium",
            "Check the visible request deadline.",
            "Inspect timeout on generation and embedding declarations.",
            "A stalled backend can hold request capacity.",
            "Set a finite timeout or document the upstream deadline.",
            timeout_retry("timeout"),
        ),
        rule(
            "RG002",
            "Missing retry policy",
            "reliability",
            Severity.low,
            "medium",
            "Check the visible retry budget.",
            "Inspect max_retries on generation and embedding declarations.",
            "Transient errors may interrupt requests.",
            "Configure bounded retries or document deliberate fail-fast behavior.",
            timeout_retry("max_retries"),
        ),
        rule(
            "RG003",
            "Large context budget",
            "cost",
            Severity.medium,
            "medium",
            "Compare explicit context budgets to a token limit.",
            "Flag context_size above the policy limit.",
            "Large contexts may increase latency and cost.",
            "Measure token usage and set an appropriate context budget.",
            context,
            16000,
        ),
        rule(
            "RG004",
            "Suspicious chunk geometry",
            "retrieval",
            Severity.medium,
            "high",
            "Check chunk size and overlap.",
            "Check size against the policy and overlap against size.",
            "Poor chunk boundaries may impair retrieval or duplicate context.",
            "Choose a positive size and an overlap smaller than it. Tune for the splitter's units.",
            chunking,
            4096,
        ),
        rule(
            "RG005",
            "Retrieval bound",
            "retrieval",
            Severity.medium,
            "medium",
            "Check explicit retrieval bounds.",
            "Check top_k against a policy range and request review for absent bounds.",
            "Large result sets can saturate context and increase latency.",
            "Set top_k or verify and document backend limits.",
            retrieval,
            100,
        ),
        rule(
            "RG006",
            "Hardcoded model identifier",
            "configuration",
            Severity.low,
            "high",
            "Locate source-level model selection.",
            "Recognize model keywords resolving to source string literals.",
            "Model changes may require a code release.",
            "Move identifiers to versioned deployment settings where appropriate.",
            models,
            requires_python=True,
        ),
        rule(
            "RG007",
            "Unsafe or unresolved YAML loader",
            "security",
            Severity.high,
            "high",
            "Check YAML deserialization calls.",
            "Resolve PyYAML imports and inspect the Loader argument.",
            "Unsafe construction can instantiate objects from untrusted input.",
            "Use yaml.safe_load or SafeLoader for untrusted YAML.",
            observed("yaml_load"),
            refs=("https://pyyaml.org/wiki/PyYAMLDocumentation",),
            requires_python=True,
        ),
        rule(
            "RG008",
            "Missing local error handler",
            "reliability",
            Severity.low,
            "medium",
            "Review error boundaries.",
            "Check retrieval and generation calls for an enclosing try body with handlers.",
            "Backend failures may propagate to users.",
            "Handle expected exceptions at a suitable application boundary.",
            guarded,
            requires_python=True,
        ),
        rule(
            "RG009",
            "Potentially sensitive logging",
            "privacy",
            Severity.high,
            "medium",
            "Identify logging of sensitive inputs.",
            "Check logging arguments for retrieved content, prompt data, sensitive identifiers or recognized credentials.",
            "Logs may retain user documents or secrets.",
            "Log identifiers and aggregate counts. Redact private content before logging.",
            observed("logging"),
            requires_python=True,
        ),
        rule(
            "RG010",
            "Source attribution needs review",
            "assurance",
            Severity.low,
            "low",
            "Look for source attribution alongside generation.",
            "Check for recognized citation calls in the same lexical scope.",
            "Users may be unable to trace an answer to its sources.",
            "Carry document identifiers into answer citations and validate them.",
            citations,
            requires_python=True,
        ),
        rule(
            "RG011",
            "Implicit component configuration",
            "configuration",
            Severity.low,
            "medium",
            "Review implicit model and retrieval settings.",
            "Check for explicit model selection or retrieval count/threshold keywords.",
            "Changing dependency defaults may alter behavior.",
            "Pin settings explicitly or record the defaults relied upon.",
            explicit,
        ),
        rule(
            "RG012",
            "Retrieval-to-generation wiring",
            "grounding",
            Severity.low,
            "medium",
            "Trace retrieved content to generation inputs.",
            "Follow content arguments through prompt assembly, filtering and reranking.",
            "A generated answer can omit the retrieved evidence.",
            "Inspect the generator input and verify the retrieved passages reach it.",
            grounding,
            refs=("https://arxiv.org/abs/2005.11401",),
        ),
    )


class RuleRegistry:
    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules = tuple(sorted(rules, key=lambda r: r.info.id))
        ids = [r.info.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ConfigurationError("Duplicate rule identifier.")

    def validate(self, settings: Settings) -> None:
        ids = {r.info.id for r in self.rules}
        requested = (
            set(settings.enabled_rules or ())
            | set(settings.disabled_rules)
            | set(settings.overrides)
        )
        if requested - ids:
            raise ConfigurationError("Unknown rule identifier. See ragguard rules.")
        for r in self.rules:
            override = settings.overrides.get(r.info.id)
            if override and override.limit and isinstance(r, StaticRule) and not r.default_limit:
                raise ConfigurationError(f"{r.info.id} does not accept a limit.")
