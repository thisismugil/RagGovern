"""Render local reports without running HTML or interpreting terminal markup."""

import json
import re
from html import escape
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote
from xml.etree import ElementTree as ET

from ragguard.exceptions import ConfigurationError
from ragguard.models import Status
from ragguard.security.io import serialize

from .contracts import Assessment, Issue


def plain(value: object) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in str(value))


def sarif(a: Assessment) -> str:
    results = []
    rules = {}
    for i in a.issues:
        if not i.file or not i.line or i.line < 1:
            continue
        path = PurePosixPath(i.file.replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts or ":" in i.file:
            continue
        rules[i.rule] = {"id": i.rule, "shortDescription": {"text": plain(i.issue)}}
        results.append(
            {
                "ruleId": i.rule,
                "level": "error" if i.mandatory else "warning",
                "message": {"text": plain(i.issue + " " + i.fix)},
                "partialFingerprints": {"ragguard/v1": i.id},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(path.as_posix())},
                            "region": {"startLine": i.line},
                        }
                    }
                ],
            }
        )
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "RagGovern",
                            "version": a.package_version,
                            "rules": list(rules.values()),
                        }
                    },
                    "results": results,
                }
            ],
        },
        indent=2,
    )


def junit(a: Assessment) -> str:
    suite = ET.Element("testsuite", name="RagGovern")
    cases = {
        **a.checks,
        **{"engine." + k: v for k, v in a.engines.items()},
        "deployment": Status.failed if a.exit_code() else Status.passed,
    }
    counts = {"failures": 0, "errors": 0, "skipped": 0}
    for key, status in cases.items():
        case = ET.SubElement(suite, "testcase", name=plain(key), classname="ragguard")
        if status == Status.passed:
            continue
        tag = (
            "failure"
            if status == Status.failed
            else "error"
            if status == Status.error
            else "skipped"
        )
        counts["skipped" if tag == "skipped" else tag + "s"] += 1
        message = (
            ", ".join(a.readiness.failed + a.readiness.missing)
            if key == "deployment"
            else status.value
        )
        ET.SubElement(case, tag, message=plain(message))
    suite.attrib.update({k: str(v) for k, v in counts.items()}, tests=str(len(cases)))
    return ET.tostring(suite, encoding="unicode")


def sections(a: Assessment, executive: bool) -> list[tuple[str, list[str], list[list[Any]]]]:
    r = a.results
    ready = a.readiness
    parts: list[tuple[str, list[str], list[list[Any]]]] = [
        (
            "Executive summary",
            ["Measure", "Observation"],
            [
                ["Profile", a.profile],
                ["Project", a.scope[:16]],
                ["Run", a.run_id],
                ["Collected", a.timestamp.isoformat()],
                ["Elapsed", f"{a.duration_s:.2f} s"],
                ["Findings", len(a.issues)],
                ["Mandatory actions", sum(i.mandatory for i in a.issues)],
                ["Measured domains", f"{ready.domain_coverage:.0%}"],
                ["Weighted score", ready.aggregate if ready.aggregate is not None else "Unknown"],
                ["Failed gates", ", ".join(ready.failed) or "None"],
                ["Missing evidence", ", ".join(ready.missing) or "None flagged"],
            ],
        ),
        (
            "Scope",
            ["Engine", "Execution", "Notes"],
            [[k, v.value, a.diagnostics.get(k, "")] for k, v in a.engines.items()],
        ),
        (
            "Scores",
            ["Domain", "Score / 100", "Measured", "Unknown", "Excluded"],
            [
                [k, v.value if v.value is not None else "—", v.measured, v.unknown, v.excluded]
                for k, v in ready.scores.items()
            ],
        ),
        (
            "Improvement plan",
            ["Horizon", "Action", "Owner", "Retest"],
            [
                [x.horizon.replace("_", " "), x.remediation, x.tracking.owner or x.role, x.retest]
                for x in a.plan.actions[: 5 if executive else None]
            ],
        ),
    ]
    if r.risk:
        parts.append(
            (
                "Risk register",
                ["Risk", "Impact score", "Owner", "Status"],
                [
                    [
                        risk.id,
                        rating.score
                        if (rating := risk.assessment.residual or risk.assessment.inherent)
                        else "Provisional",
                        risk.owner.role if risk.owner else "Unassigned",
                        risk.status,
                    ]
                    for risk in r.risk.risks
                ],
            )
        )
    if r.governance:
        parts.append(
            (
                "Maturity and evidence",
                ["Domain", "Maturity", "Applicable", "Untested", "Evidence complete"],
                [
                    [k, v["level"], v["applicable"], v["untested"], v["evidence_completeness"]]
                    for k, v in r.governance.maturity["domains"].items()
                ],
            )
        )
    if not executive:
        if r.static:
            parts.append(
                (
                    "Architecture",
                    ["Role", "Component", "Detection", "Source"],
                    [
                        [c.kind, c.name, c.detection, c.evidence.file]
                        for c in r.static.architecture.components
                    ],
                )
            )
        if r.evaluation:
            parts.append(
                (
                    "Evaluation and performance",
                    ["Metric", "Mean", "Measured", "Missing", "Percentiles"],
                    [
                        [k, v.mean, v.measured, v.missing + v.skipped + v.errors, v.percentiles]
                        for k, v in r.evaluation.aggregates.items()
                    ],
                )
            )
        if r.governance:
            parts.append(
                (
                    "Model inventory",
                    ["Role", "Identifier", "Provider", "Revision"],
                    [
                        [m.fields.get(k) for k in ("role", "identifier", "provider", "revision")]
                        for m in r.governance.inventory.models
                    ],
                )
            )
            parts.append(
                (
                    "Control tests",
                    ["ID", "Design", "Operation", "Decision"],
                    [
                        [c.control, c.design.value, c.operation.value, c.policy.value]
                        for c in r.governance.controls
                    ],
                )
            )
        parts.append(
            (
                "Findings and evidence",
                ["Rule", "Severity", "Component", "Observation", "Reference"],
                [
                    [i.rule, i.severity.value, i.component, i.issue, ", ".join(i.evidence)]
                    for i in a.issues
                ],
            )
        )
        parts.append(
            (
                "Proposed experiments",
                ["Finding", "Hypothesis", "Guidance", "Effort"],
                [[x.issue, x.hypothesis, x.guidance, x.effort] for x in a.plan.actions],
            )
        )
    parts.append(("Limitations", ["Interpretation"], [[s] for s in a.limitations]))
    return parts


def markdown(value: object) -> str:
    return re.sub(r"([\\\x60*_\[\]()|!#~])", r"\\\1", escape(plain(value)))


def render(a: Assessment, fmt: str = "text", *, executive: bool = False) -> str:
    if fmt == "json":
        if executive:
            return json.dumps(
                a.model_dump(
                    mode="json",
                    include={
                        "profile",
                        "timestamp",
                        "readiness",
                        "engines",
                        "limitations",
                        "run_id",
                    },
                ),
                indent=2,
            )
        return a.model_dump_json(indent=2)
    if fmt == "csv":
        return (
            serialize({"issues": [i.model_dump(mode="json") for i in a.issues]}, "csv", "issues")
            if a.issues
            else ",".join(Issue.model_fields)
        )
    if fmt == "junit":
        return junit(a)
    if fmt == "sarif":
        return sarif(a)
    if fmt not in ("html", "markdown", "text"):
        raise ConfigurationError("Use text, json, csv, markdown, html, sarif or junit.")
    outcome = a.readiness.outcome.replace("_", " ").capitalize()
    parts = sections(a, executive)
    if fmt == "html":
        body = [
            f"<header><div><small>RAGGOVERN / {'EXECUTIVE' if executive else 'TECHNICAL'} REPORT</small><h1>{escape(outcome)}</h1>{escape(a.timestamp.date().isoformat())} · {len(a.issues)} findings · {len(a.readiness.failed)} failed gates</div></header><main>"
        ]
        for label, columns, rows in parts:
            body.append(
                "<section><h2>"
                + escape(label)
                + "</h2><table><thead><tr>"
                + "".join("<th>" + escape(c) + "</th>" for c in columns)
                + "</tr></thead><tbody>"
            )
            for row in rows:
                body.append(
                    "<tr>" + "".join("<td>" + escape(plain(v)) + "</td>" for v in row) + "</tr>"
                )
            body.append("</tbody></table></section>")
        if not executive:
            body.append(
                "<details><summary>Original reports and evidence</summary><pre>"
                + escape(a.model_dump_json(indent=2))
                + "</pre></details>"
            )
        body.append("<footer>RagGovern · Local assessment · Human review required</footer></main>")
        return (
            Path(__file__)
            .with_name("template.html")
            .read_text(encoding="utf-8")
            .replace("$body", "".join(body))
        )
    lines = ["# RagGovern · " + outcome if fmt == "markdown" else "RagGovern  |  " + outcome]
    for title, cols, rows in parts:
        if not rows:
            continue
        lines.extend(["", ("## " if fmt == "markdown" else "") + title])
        if fmt == "markdown":
            lines.extend([" | ".join(cols), " | ".join("---" for _ in cols)])
            lines.extend(" | ".join(markdown(v) for v in row) for row in rows)
        else:
            lines.append("  |  ".join(cols))
            lines.extend("  |  ".join(plain(v) for v in row) for row in rows)
    return "\n".join(lines)
