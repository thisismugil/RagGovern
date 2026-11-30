"""Evaluation evidence, aggregation and approved-baseline comparison."""

import json
import math
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from statistics import fmean, pstdev
from typing import Any, Literal

from pydantic import Field, ValidationError

from ragguard.evidence import redact
from ragguard.exceptions import ConfigurationError
from ragguard.models import Model

from .contracts import Response, Usage
from .data import read_text
from .metrics import METRICS, Definition, Score


class Sample(Model):
    case_id: str
    repeat: int
    timestamp: datetime
    mode: Literal["black_box", "white_box", "unavailable"]
    status: Literal["ok", "timeout", "error", "skipped", "not_assessed"]
    evidence_hash: str | None = None
    model: str | None = None
    usage: Usage | None = None
    document_count: int | None = None
    stage_ms: dict[str, float] = Field(default_factory=dict)
    ranking_scores: list[float | None] | None = None
    scores: dict[str, Score]


class Aggregate(Model):
    mean: float | None
    measured: int
    cases: int
    missing: int
    errors: int
    skipped: int
    percentiles: dict[str, float] = Field(default_factory=dict)
    interval_95: tuple[float, float] | None = None
    within_case_sd: float | None = None


class Change(Model):
    metric: str
    delta: float | None
    status: Literal["improved", "regressed", "stable", "insufficient"]
    newly_failing: list[str] = Field(default_factory=list)


class Comparison(Model):
    compatible: bool
    warnings: list[str]
    changes: list[Change]


class EvaluationReport(Model):
    version: Literal[1] = 1
    timestamp: datetime
    dataset_version: str
    dataset_hash: str
    split: str
    origin: str
    reviewed: bool
    adapter_kind: str
    adapter_revision: str
    adapter_hash: str
    evaluator_hash: str
    evaluator_models: dict[str, str]
    metric_versions: dict[str, str]
    definitions: dict[str, Definition]
    execution: dict[str, Any]
    thresholds: dict[str, float]
    samples: list[Sample]
    aggregates: dict[str, Aggregate]
    violations: list[str]
    comparison: Comparison | None = None

    def assert_passed(self) -> None:
        if self.violations:
            raise AssertionError(", ".join(self.violations))
        if self.incomplete:
            raise AssertionError("Evaluation contains unavailable or incomplete measurements.")

    @property
    def incomplete(self) -> bool:
        return any(s.status != "ok" for s in self.samples) or any(
            a.measured != len(self.samples) for a in self.aggregates.values()
        )

    def approve(self, path: Path) -> None:
        if self.violations or self.incomplete or self.origin == "synthetic" and not self.reviewed:
            raise ConfigurationError(
                "Approval requires complete measurements, passing gates and reviewed synthetic labels."
            )
        save(path, Baseline(approved=True, report=self))


class Baseline(Model):
    version: Literal[1] = 1
    approved: Literal[True]
    report: EvaluationReport


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    position = q * (len(ordered) - 1)
    lo, hi = math.floor(position), math.ceil(position)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (position - lo)


def aggregate(samples: list[Sample], name: str) -> Aggregate:
    by_case: dict[str, list[float]] = defaultdict(list)
    counts: Counter[str] = Counter()
    for sample in samples:
        score = sample.scores[name]
        counts[score.status] += 1
        if score.status == "measured" and score.value is not None:
            by_case[sample.case_id].append(score.value)
    values = [v for group in by_case.values() for v in group]
    means = [fmean(group) for group in by_case.values()]
    sds = [pstdev(group) for group in by_case.values() if len(group) > 1]
    interval = None
    n = len(values)
    if (
        name
        in {
            "success_rate",
            "failure_rate",
            "timeout_rate",
            "hit_rate_at_k",
            "exact_match",
            "normalized_exact_match",
        }
        and n >= 5
        and n == len(by_case)
    ):
        p = fmean(values)
        z = 1.95996398454
        center = p + z * z / (2 * n)
        margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
        scale = 1 + z * z / n
        interval = (max(0.0, (center - margin) / scale), min(1.0, (center + margin) / scale))
    return Aggregate(
        mean=fmean(means) if means else None,
        measured=n,
        cases=len(means),
        missing=counts["not_assessed"],
        errors=counts["error"],
        skipped=counts["skipped"],
        within_case_sd=fmean(sds) if sds else None,
        percentiles={f"p{p}": percentile(values, p / 100) for p in (50, 95, 99)}
        if values and METRICS[name].unit == "ms"
        else {},
        interval_95=interval,
    )


def ranking_distribution(samples: list[Sample]) -> dict[int, dict[str, float]]:
    """Summarize available native scores by one-based rank, preserving coverage."""
    ranks: dict[int, list[float]] = defaultdict(list)
    counts: Counter[int] = Counter()
    for row in samples:
        for rank, score in enumerate(row.ranking_scores or [], 1):
            counts[rank] += 1
            if score is not None:
                ranks[rank].append(score)
    return {
        rank: {
            "documents": count,
            "scored": len(ranks[rank]),
            **(
                {"mean": fmean(ranks[rank]), "p50": percentile(ranks[rank], 0.5)}
                if ranks[rank]
                else {}
            ),
        }
        for rank, count in sorted(counts.items())
    }


def meets(name: str, value: float, target: float) -> bool:
    return value <= target if METRICS[name].lower_better else value >= target


def failing_cases(report: EvaluationReport, name: str, threshold: float) -> set[str]:
    grouped: dict[str, list[Score]] = defaultdict(list)
    for sample in report.samples:
        grouped[sample.case_id].append(sample.scores[name])
    return {
        case
        for case, scores in grouped.items()
        if any(s.value is None for s in scores)
        or not meets(name, fmean(s.value for s in scores if s.value is not None), threshold)
    }


def compare(
    old: EvaluationReport, new: EvaluationReport, tolerances: dict[str, float], minimum: int
) -> Comparison:
    warnings = []
    if old.dataset_hash != new.dataset_hash:
        warnings.append("Dataset content, labels, provenance or selection changed.")
    if old.evaluator_hash != new.evaluator_hash:
        warnings.append(
            "Metric selection, cutoff, repeats, pricing or evaluator configuration changed."
        )
    if warnings:
        return Comparison(compatible=False, warnings=warnings, changes=[])
    if old.adapter_hash != new.adapter_hash:
        warnings.append("Target adapter configuration or trace changed.")
    if {s.model for s in old.samples} != {s.model for s in new.samples}:
        warnings.append("Reported target models changed.")
    changes = []
    for name, current in new.aggregates.items():
        before = old.aggregates[name]
        delta = None
        status: Literal["improved", "regressed", "stable", "insufficient"] = "insufficient"
        newly = (
            sorted(
                failing_cases(new, name, new.thresholds[name])
                - failing_cases(old, name, new.thresholds[name])
            )
            if name in new.thresholds
            else []
        )
        if (
            min(current.cases, before.cases) >= minimum
            and before.mean is not None
            and current.mean is not None
            and current.measured == len(new.samples)
            and before.measured == len(old.samples)
        ):
            delta = current.mean - before.mean
            signed = -delta if METRICS[name].lower_better else delta
            tol = tolerances.get(name, 0.0)
            status = "regressed" if signed < -tol else "improved" if signed > tol else "stable"
        changes.append(Change(metric=name, delta=delta, status=status, newly_failing=newly))
    return Comparison(compatible=True, warnings=warnings, changes=changes)


def read_baseline(path: Path) -> Baseline:
    try:
        return Baseline.model_validate_json(read_text(path))
    except ValidationError:
        raise ConfigurationError("Invalid approved baseline.") from None


def save(path: Path, value: Model | dict[str, Any]) -> None:
    payload = (
        value.model_dump_json(indent=2)
        if isinstance(value, Model)
        else json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False)
    )
    try:
        with path.open("x", encoding="utf-8") as f:
            try:
                f.write(payload + "\n")
            except OSError:
                f.close()
                path.unlink(missing_ok=True)
                raise
    except OSError:
        raise ConfigurationError("Choose a new writable output path.") from None


def safe_id(value: str) -> str:
    from .data import fingerprint

    return (
        value
        if redact(value) == value and re.fullmatch(r"[A-Za-z0-9_.:/@-]{1,160}", value)
        else "id-" + fingerprint(value)[:16]
    )


def sanitized(value: Any) -> Any:
    from ragguard.evidence import credential_field

    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [sanitized(v) for v in value]
    if isinstance(value, dict):
        return {
            redact(str(k)): "[REDACTED]" if credential_field(str(k)) else sanitized(v)
            for k, v in value.items()
        }
    return value


def access_mode(r: Response) -> Literal["black_box", "white_box", "unavailable"]:
    if r.error:
        return "unavailable"
    return (
        "white_box"
        if any(
            x is not None for x in (r.documents, r.usage, r.model, r.retrieval_ms, r.generation_ms)
        )
        or r.stages
        else "black_box"
    )


def now() -> datetime:
    return datetime.now(UTC)
