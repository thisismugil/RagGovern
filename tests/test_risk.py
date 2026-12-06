import json

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from ragguard.cli import app
from ragguard.config import Settings
from ragguard.evaluation import EvaluationRunner
from ragguard.exceptions import ConfigurationError
from ragguard.models import Status
from ragguard.risk import Context, Matrix, RiskPolicy, assess, compare, rating
from ragguard.security import SecurityPolicy, assess_security
from ragguard.security.imports import evaluation
from ragguard.security.io import load, serialize
from ragguard.security.models import Category


@pytest.fixture
def report(security_dir):
    return assess_security(
        Settings(project=security_dir / "project"),
        load(security_dir / "security.yaml", SecurityPolicy),
        base=security_dir,
    )


def test_grouping_and_provenance(report):
    a = assess(report, RiskPolicy())
    assert all(
        r.assessment.provisional and r.assessment.inherent is None and r.assessment.residual is None
        for r in a.risks
    )
    repeated = report.model_copy(
        update={"records": list(reversed(report.records)) + report.records}
    )
    assert assess(repeated, RiskPolicy()) == a
    row = next(r for r in report.records if r.status == Status.failed and r.rule == "PR.email")
    other = row.model_copy(update={"rule": "PR.credential", "id": "another"})
    combined = assess(report.model_copy(update={"records": [row, other]}), RiskPolicy())
    assert len(combined.risks) == 1 and len(combined.risks[0].triggering_findings) == 2
    assert "AML.T0051" in next(
        r.references for r in report.records if r.rule == "RT.indirect_injection"
    )


@pytest.mark.parametrize(
    ("likelihood", "impact", "value", "level"),
    [(1, 1, 1, "low"), (1, 5, 5, "medium"), (2, 5, 10, "high"), (4, 5, 20, "critical")],
)
def test_matrix_boundaries(likelihood, impact, value, level):
    r = rating(likelihood, impact, Category.privacy, Matrix())
    assert (r.score, r.priority.value) == (value, level)
    assert r.above_appetite == (value > 9) and r.escalate == (value >= 17)
    assert rating(None, impact, Category.privacy, Matrix()) is None


def test_residual_requires_evidence_and_acceptance_requires_decision(report):
    key = assess(report, RiskPolicy()).risks[0].id
    inputs = {
        "likelihood": 4,
        "impact": 5,
        "business_context": "Verified by data owner.",
        "controls": [{"control": "ACL"}],
    }
    p = RiskPolicy(entries={key: Context(**inputs)})
    result = assess(report, p)
    r = next(r for r in result.risks if r.id == key)
    assert (
        r.assessment.inherent.score == 20
        and r.assessment.residual is None
        and key in result.policy_violations
    )
    residual = {**inputs, "residual_likelihood": 2, "residual_impact": 3}
    with pytest.raises(ValidationError):
        Context(**residual)
    ctx = Context(
        **{**residual, "controls": [{"control": "ACL", "effectiveness_evidence": "review-01"}]}
    )
    result = assess(report, RiskPolicy(entries={key: ctx}))
    assert (
        next(r for r in result.risks if r.id == key).assessment.residual.score == 6
        and key not in result.policy_violations
    )
    with pytest.raises(ValidationError):
        Context(status="accepted")
    with pytest.raises(ValidationError):
        Context(strategy="accept")
    approval = {
        "approver": "human-reviewer",
        "reference": "review-01",
        "rationale": "Owner adjudication",
        "date": "2026-01-01",
    }
    ctx = Context(**residual, residual_approval=approval)
    assert next(
        r for r in assess(report, RiskPolicy(entries={key: ctx})).risks if r.id == key
    ).assessment.provisional
    approved = Context(
        **inputs,
        strategy="accept",
        status="accepted",
        acceptance=approval,
        owner={"role": "privacy-lead"},
    )
    assert key not in assess(report, RiskPolicy(entries={key: approved})).policy_violations


def test_compare_unverified_and_approved_closures(report):
    old = assess(report, RiskPolicy())
    key = old.risks[0].id
    p = RiskPolicy(
        entries={
            key: Context(
                likelihood=4, impact=5, business_context="Reviewed impact", status="in_progress"
            )
        }
    )
    current = assess(report, p)
    diff = compare(old, current)
    assert diff.changed == [key] and key in diff.unresolved_high
    missing = report.model_copy(
        update={
            "records": [r for r in report.records if r.id not in old.risks[0].triggering_findings]
        }
    )
    a = assess(missing, RiskPolicy())
    assert compare(old, a).unverified_absence == [key] and not compare(old, a).resolved
    assert compare(a, old).introduced == [key]
    p = RiskPolicy(
        closures={
            key: {
                "approver": "owner",
                "reference": "retest-01",
                "rationale": "Retest reviewed",
                "date": "2026-01-01",
            }
        }
    )
    assert compare(old, assess(missing, p)).resolved == [key]
    partial = assess(missing.model_copy(update={"coverage": "different"}), p)
    assert not compare(old, partial).comparable and not compare(old, partial).resolved
    with pytest.raises(ConfigurationError):
        assess(report, p)
    with pytest.raises(ConfigurationError):
        compare(old, a.model_copy(update={"scope": "other"}))


def test_weights_and_matrix_validation():
    assert rating(2, 4, Category.privacy, Matrix(weights={Category.privacy: 1.5})).score == 12
    with pytest.raises(ValidationError):
        Matrix(boundaries=(1, 1, 2))
    with pytest.raises(ValidationError):
        Context(likelihood=6)
    with pytest.raises(ValidationError):
        Context(likelihood=3, impact=2)


def test_existing_evaluation_adapter(evaluation_dir):
    r = EvaluationRunner.from_file(evaluation_dir / "suite.yaml").run(offline=True)
    rows = evaluation(r)
    assert rows and all(x.source == "evaluation" and x.status == Status.passed for x in rows)
    thresholds = r.thresholds | {"citation_correctness": 0.9}
    rows = evaluation(r.model_copy(update={"thresholds": thresholds}))
    assert any(x.rule == "citation_correctness" and x.status == Status.failed for x in rows)


def test_register_cli_csv_and_compare(report, tmp_path):
    runner = CliRunner()
    src = tmp_path / "security.json"
    src.write_text(report.model_dump_json())
    target = tmp_path / "register.json"
    assert (
        runner.invoke(
            app, ["risk", "assess", str(src), "--format", "json", "--output", str(target)]
        ).exit_code
        == 0
    )
    csv_result = runner.invoke(app, ["risk", "register", str(target), "--format", "csv"])
    assert csv_result.exit_code == 0 and "triggering_findings" in csv_result.stdout
    diff = runner.invoke(app, ["risk", "compare", str(target), str(target), "--format", "json"])
    assert diff.exit_code == 0 and json.loads(diff.stdout)["changed"] == []
    assert "'=x" in serialize({"rows": [{"field": "=x"}]}, "csv", "rows")
