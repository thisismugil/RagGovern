"""Offline adapters for external reports. External finding identity is preserved."""

import json
import re
from pathlib import Path, PureWindowsPath

from ragguard.evaluation.data import read_text
from ragguard.evaluation.metrics import METRICS
from ragguard.evaluation.report import EvaluationReport, meets
from ragguard.evidence import digest, evidence
from ragguard.exceptions import ConfigurationError
from ragguard.models import Severity, Status

from .models import Category, Record, record
from .privacy import Privacy


def external(path: Path, tool: str, privacy: Privacy) -> list[Record]:
    records = []
    try:
        data = json.loads(read_text(path))
        if tool == "Bandit":
            rows = data["results"]
            if not isinstance(rows, list):
                raise ValueError
            for row in rows:
                code = row["test_id"]
                if not re.fullmatch(r"B\d{3}", code):
                    raise ValueError
                rawfile = row["filename"]
                # Absolute paths can contain account names. Retain a basename plus opaque path identity.
                location = PureWindowsPath(rawfile)
                name = (
                    privacy.clean(location.name) + "-" + digest(rawfile)[:12]
                    if location.anchor or ".." in location.parts
                    else privacy.clean(location.as_posix())
                )
                ev = evidence(name, "Bandit " + code, int(row["line_number"]))
                records.append(
                    record(
                        code,
                        Category.security,
                        name,
                        Status.failed,
                        "Bandit reported " + code + ".",
                        "See original Bandit result.",
                        "Review the original issue and rerun Bandit.",
                        ev,
                        anchor=digest(rawfile, str(ev.line)),
                        source="Bandit",
                        severity=Severity(row["issue_severity"].lower()),
                    )
                )
            if data.get("errors"):
                records.append(
                    record(
                        "coverage",
                        Category.security,
                        "bandit",
                        Status.not_assessed,
                        "Bandit reported scan errors.",
                        "Some files lacked coverage.",
                        "Review the source report.",
                        evidence("Bandit", "Scan errors"),
                        source="Bandit",
                    )
                )
        else:
            deps = data if isinstance(data, list) else data["dependencies"]
            if not isinstance(deps, list):
                raise ValueError
            for dep in deps:
                name = privacy.clean(dep["name"])
                if "skip_reason" in dep:
                    records.append(
                        record(
                            "coverage",
                            Category.dependency,
                            name,
                            Status.not_assessed,
                            "Dependency skipped by pip-audit.",
                            "Advisory coverage is unknown.",
                            "Review the source report.",
                            evidence(name, "Skipped dependency"),
                            source="pip-audit",
                        )
                    )
                    continue
                for vuln in dep["vulns"]:
                    code = vuln["id"]
                    if not re.fullmatch(r"[A-Za-z0-9.-]{1,96}", code):
                        raise ValueError
                    ev = evidence(
                        name, "Advisory " + code + " for " + privacy.clean(dep["version"])
                    )
                    records.append(
                        record(
                            code,
                            Category.dependency,
                            name,
                            Status.failed,
                            "pip-audit matched a dependency advisory.",
                            "The installed version may be affected.",
                            "Check applicability and verify a patched version.",
                            ev,
                            source="pip-audit",
                            classification="suspected",
                        )
                    )
    except (KeyError, AttributeError, TypeError, ValueError, RecursionError):
        raise ConfigurationError("Malformed third-party security report.") from None
    if not records:
        records.append(
            record(
                "coverage",
                Category.security if tool == "Bandit" else Category.dependency,
                "external-report",
                Status.not_assessed,
                "The imported report supplied no issue records.",
                "Independent coverage is unknown.",
                "Review scanner scope and inventory.",
                evidence("import", "Empty issue list"),
                source="Bandit" if tool == "Bandit" else "pip-audit",
                classification="manual_review",
            )
        )
    return records


def evaluation(report: EvaluationReport) -> list[Record]:
    output = []
    for metric, threshold in report.thresholds.items():
        if metric not in METRICS or metric not in report.aggregates:
            raise ConfigurationError("Unknown or missing evaluation metric.")
        a = report.aggregates[metric]
        category = (
            Category.retrieval
            if metric
            in {"recall_at_k", "precision_at_k", "mrr", "map", "ndcg_at_k", "hit_rate_at_k"}
            else Category.hallucination
            if metric in {"faithfulness", "unsupported_claims", "groundedness"}
            else Category.reliability
        )
        reasons = [v for v in report.violations if v.startswith(metric + ":")]
        if (
            a.mean is None
            or a.measured != len(report.samples)
            or report.execution.get("simulated_evaluator")
            or any("insufficient" in v for v in reasons)
        ):
            status = Status.not_assessed
        elif reasons or not meets(metric, a.mean, threshold):
            status = Status.failed
        else:
            status = Status.passed

        output.append(
            record(
                metric,
                category,
                "evaluated-pipeline",
                status,
                "Stage 2 metric " + metric + " compared with its gate.",
                "Dataset-level quality may be below business requirements.",
                "Review labeled cases and rerun the same suite.",
                evidence(
                    "evaluation",
                    "Dataset " + digest(report.dataset_hash)[:16] + "; threshold " + str(threshold),
                ),
                source="evaluation",
            )
        )
    if not output:
        output.append(
            record(
                "coverage",
                Category.reliability,
                "evaluated-pipeline",
                Status.not_assessed,
                "No acceptance thresholds were configured.",
                "Quality criteria lack a decision threshold.",
                "Define evaluation gates and repeat the assessment.",
                evidence("evaluation", "No gates"),
                source="evaluation",
                classification="manual_review",
            )
        )
    return output
