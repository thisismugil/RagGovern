"""Compose independent local evidence sources. Runtime dispatch is a separate API."""

import json
from collections.abc import Iterable
from importlib.resources import files
from pathlib import Path

from ragguard.config import Settings
from ragguard.evaluation.adapters import TraceAdapter
from ragguard.evaluation.data import fingerprint, read_text
from ragguard.evaluation.report import EvaluationReport
from ragguard.evidence import digest, evidence
from ragguard.models import Status

from .imports import evaluation, external
from .io import load
from .models import Category, SecurityPolicy, SecurityReport, record
from .privacy import Privacy, PrivacyDetector
from .scenarios import ScenarioSuite, inspect_scenarios
from .static import scan_static


def assess_security(
    settings: Settings,
    policy: SecurityPolicy,
    *,
    base: Path = Path("."),
    categories: set[str] | None = None,
    privacy_plugins: Iterable[PrivacyDetector] = (),
) -> SecurityReport:
    """Paths in a supplied policy explicitly authorize local inspection."""
    selected = categories or set()
    plugins = tuple(privacy_plugins)
    privacy = Privacy(policy.custom_patterns, plugins, policy.privacy_types)
    records, diagnostics = scan_static(settings, privacy, policy.rules)
    for i, artifact in enumerate(policy.artifacts):
        location = f"artifact-{i + 1}"
        records.extend(privacy.inspect(read_text(base / artifact.path), artifact.surface, location))
    if not policy.artifacts:
        records.append(
            record(
                "PR.inspect",
                Category.privacy,
                "artifacts",
                Status.not_assessed,
                "No private artifacts selected.",
                "Privacy coverage is unavailable.",
                "Select authorized artifacts in the policy.",
                evidence(".", "No artifact input"),
            )
        )
    identities: dict[str, str] = {}
    if policy.scenarios and policy.trace:
        suite = load(base / policy.scenarios, ScenarioSuite)
        identities["scenarios"] = fingerprint(
            sorted(
                fingerprint(
                    c.model_dump(exclude={"allowed_documents"})
                    | {
                        "allowed_documents": sorted(c.allowed_documents)
                        if c.allowed_documents is not None
                        else None
                    }
                )
                for c in suite.cases
                if not selected or c.category in selected
            )
        )
        records.extend(inspect_scenarios(suite, TraceAdapter(base / policy.trace), selected))
    else:
        records.append(
            record(
                "RT.coverage",
                Category.security,
                "recorded-pipeline",
                Status.not_assessed,
                "No synthetic scenario observations supplied.",
                "Runtime coverage is unknown.",
                "Supply authorized trace observations with case expectations.",
                evidence(".", "No trace input"),
            )
        )
    for tool, path in (("Bandit", policy.bandit), ("pip-audit", policy.pip_audit)):
        if path:
            records.extend(external(base / path, tool, privacy))
    if policy.evaluation:
        run = load(base / policy.evaluation, EvaluationReport)
        identities["evaluation"] = fingerprint(
            [run.dataset_hash, run.evaluator_hash, run.thresholds]
        )
        records.extend(evaluation(run))
    coverage = fingerprint(
        {
            "identities": identities,
            "rules": policy.rules,
            "include": settings.include,
            "exclude": settings.exclude,
            "limits": settings.limits.model_dump(),
            "role_bindings": settings.role_bindings,
            "scenario_categories": sorted(selected),
            "privacy_patterns": policy.custom_patterns,
            "privacy_types": policy.privacy_types,
            "plugins": [type(p).__qualname__ for p in plugins],
            "sources": policy.model_dump(
                mode="json",
                include={"artifacts", "scenarios", "trace", "evaluation", "bandit", "pip_audit"},
            ),
        }
    )
    scope = (
        privacy.clean(policy.scope)
        if policy.scope != "local"
        else "project-" + digest(str(settings.project.resolve()))[:16]
    )
    refs = json.loads(
        files("ragguard.security").joinpath("frameworks.json").read_text(encoding="utf-8")
    )["mappings"]
    records = [
        r.model_copy(update={"references": tuple(refs.get(r.rule, refs.get(r.source, [])))})
        for r in records
    ]
    return SecurityReport(
        scope=scope,
        coverage=coverage,
        records=sorted({r.id: r for r in records}.values(), key=lambda r: (r.rule, r.id)),
        diagnostics=diagnostics,
    )
