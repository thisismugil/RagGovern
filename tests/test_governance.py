"""Local, generated records only. No external assessors, endpoints or credentials."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from ragguard import RAGGuard
from ragguard.cli import app
from ragguard.config import Settings
from ragguard.evaluation import EvaluationRunner
from ragguard.exceptions import ConfigurationError
from ragguard.governance import (
    AssuranceRunner,
    Condition,
    Manifest,
    Policy,
    authorized,
    catalog,
    evaluate,
    read_policy,
)
from ragguard.risk import RiskPolicy, assess
from ragguard.security import SecurityPolicy, assess_security
from ragguard.security.io import load

TODAY = datetime.now(UTC).date()


def write(path, data):
    path.write_text(json.dumps(data, default=str), encoding="utf8")
    return path


@pytest.fixture
def base():
    return {
        "version": 1,
        "system": {"id": "guide", "purpose": "Staff guidance", "owner": "service lead"},
        "profiles": {
            "production": {
                "required": ["CHG01"],
                "assignments": {"CHG01": {"owner": "release lead"}},
            }
        },
    }


def submission(
    root, phase="design", age=0, kind="change_approval", control="CHG01", decision="approved"
):
    name = f"{phase}-{age}.txt"
    (root / name).write_text(f"private@example.org signed {name}")
    return dict(
        control=control,
        phase=phase,
        kind=kind,
        decision=decision,
        reviewer="person@example.org",
        observed=TODAY - timedelta(days=age),
        path=name,
    )


def row(report, key="CHG01"):
    return next(r for r in report.controls if r.control == key)


def test_catalog_and_applicability(tmp_path, base):
    controls = catalog().controls
    assert len({c.domain for c in controls}) == 16
    assert len({c.id for c in controls}) == len(controls)
    settings = base["profiles"]["production"]
    settings["assignments"]["CHG01"]["applies_when"] = {
        "fact": "system.criticality",
        "value": "high",
    }
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(base))
    report = RAGGuard.govern(path)
    assert row(report).policy == "not_assessed" and report.deployment == "failed"
    assert report.maturity["overall"]["applicable"] == len(controls)
    base["system"]["criticality"] = "low"
    path.write_text(yaml.safe_dump(base))
    assert row(RAGGuard.govern(path)).conclusion == "not_applicable"


def test_grammar_and_unknown():
    node = Condition.model_validate(
        {
            "all_of": [
                {"fact": "id", "op": "in", "value": ["x"]},
                {"negate": {"fact": "deny", "value": True}},
            ]
        }
    )
    assert evaluate(node, {"id": "x"}) == "not_assessed"
    assert evaluate(node, {"id": "x", "deny": False}) == "passed"
    assert evaluate(node, {"id": "other"}) == "failed"
    assert (
        evaluate(
            Condition(fact="security.SG009", op="ne", value="failed"),
            {"security.SG009": "not_assessed"},
        )
        == "not_assessed"
    )
    assert evaluate(Condition(fact="a", op="gte", value=1), {"a": True}) == "error"
    assert evaluate(Condition(fact="a", value=1), {"a": True}) == "failed"
    assert evaluate(Condition(fact="a", op="subset", value=["x"]), {"a": []}) == "not_assessed"
    for obj in (
        {"exec": "danger()"},
        {"fact": "system.id", "op": "eval", "value": "x"},
        {"any_of": []},
        {"fact": "id", "value": "x", "negate": {"fact": "b", "value": True}},
    ):
        with pytest.raises(ValidationError):
            Condition.model_validate(obj)


def test_history_and_integrity(tmp_path, base):
    docs = [submission(tmp_path), submission(tmp_path, "operation")]
    docs[1]["sampling"] = {"population": 50, "size": 5, "method": "random"}
    base["evidence"] = docs
    path = write(tmp_path / "policy.json", base)
    point = RAGGuard.govern(path)
    assert row(point).conclusion == "effective" and point.deployment == "passed"
    assert point.manifest.verify(authorized(read_policy(path)[0], path))
    assert "example.org" not in point.model_dump_json()
    start = TODAY - timedelta(days=30)
    period = RAGGuard.govern(path, start=start)
    assert row(period).operation != "effective" and period.deployment == "failed"
    docs.append(submission(tmp_path, "operation", 29))
    period = RAGGuard.govern(write(path, base), start=start)
    assert row(period).operation == "effective"
    assert period.maturity["overall"]["effective"] == 1
    assert period.maturity["overall"]["weighted_effectiveness"] == pytest.approx(1 / 21)
    raw = period.manifest.model_dump(mode="json")
    raw["records"][0]["facts"]["tampered"] = True
    assert not Manifest.model_validate(raw).verify()
    (tmp_path / docs[0]["path"]).write_text("changed")
    assert period.manifest.verify() and not period.manifest.verify(
        authorized(read_policy(path)[0], path)
    )


def test_exceptions_and_stale(tmp_path, base):
    base["evidence"] = [submission(tmp_path, age=400), submission(tmp_path, "operation", 100)]
    approval = dict(
        control="CHG01",
        system="guide",
        profile="production",
        approved=TODAY - timedelta(days=5),
        expires=TODAY,
        approver="chair",
        justification="bounded pilot",
    )
    base["exceptions"] = [approval]
    path = write(tmp_path / "policy.json", base)
    report = RAGGuard.govern(path)
    assert report.deployment == "failed" and not row(report).waived
    assert all(r.source != "submission.0" for r in report.manifest.records)
    approval["expires"] = TODAY + timedelta(days=1)
    waived = RAGGuard.govern(write(path, base))
    assert row(waived).waived and row(waived).policy == "not_assessed"
    assert waived.deployment == "passed" and waived.maturity["overall"]["effective"] == 0
    approval["system"] = "other"
    with pytest.raises(ConfigurationError):
        read_policy(write(path, base))


def test_high_quality_does_not_grant_access_or_approval(
    tmp_path, base, evaluation_dir, security_dir
):
    suite = EvaluationRunner.from_file(evaluation_dir / "suite.yaml").run(offline=True)
    settings = Settings(project=security_dir / "project")
    security = assess_security(
        settings, load(security_dir / "security.yaml", SecurityPolicy), base=security_dir
    )
    register = assess(security, RiskPolicy())
    scan = RAGGuard(settings).scan()
    base["inputs"] = {
        "static": "scan.json",
        "scanned_on": TODAY,
        "evaluation": "evaluation.json",
        "security": "security.json",
        "risk_register": "risks.json",
    }
    for filename, model in zip(
        ("scan", "evaluation", "security", "risks"), (scan, suite, security, register), strict=True
    ):
        (tmp_path / f"{filename}.json").write_text(model.model_dump_json())
    base["profiles"]["production"].update(
        thresholds={"token_f1": 0.99}, required=["RET01", "CHG01", "GEN01"]
    )
    path = write(tmp_path / "p.json", base)
    report = RAGGuard.govern(path)
    assert row(report, "GEN01").technical == "passed"
    assert row(report, "GEN01").design == "insufficient_evidence"
    assert row(report, "RET01").technical == "failed"
    assert set(row(report, "RET01").risk_ids) & {r.id for r in register.risks}
    assert report.deployment == "failed" and "CHG01" in report.blockers
    assert row(report, "MON01").technical == "not_assessed"
    assert "Private reference" not in report.model_dump_json()
    invalid = suite.model_copy(update={"execution": {"simulated_evaluator": True}})
    (tmp_path / "evaluation.json").write_text(invalid.model_dump_json())
    assert row(RAGGuard.govern(path), "GEN01").technical == "not_assessed"


def test_snapshots_and_policy_import(tmp_path, base):
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("original")
    base["inputs"] = {"tracked": {"prompts": ["prompt.txt"]}}
    control = catalog().controls[0].model_dump(mode="json")
    control.update(id="ORG01", test={"fact": "system.owner", "op": "present"})
    write(tmp_path / "org.json", {"version": 1, "controls": [control]})
    base["catalogs"] = ["org.json"]
    path = write(tmp_path / "p.json", base)
    prior = RAGGuard.govern(path)
    assert row(prior, "ORG01").technical == "passed"
    prompt.write_text("changed")
    base["models"] = [dict(role="embedding", identifier="e1")]
    current = RAGGuard.govern(write(path, base), previous=prior)
    assert "GEN02" in current.changes["prompts"]
    assert "MOD01" in current.changes["embedding"]
    assert current.inventory.models[0].provenance["license"] == "unknown"
    assert row(current, "MOD02").technical == "failed"
    base["controls"] = [control]
    with pytest.raises(ConfigurationError):
        read_policy(write(path, base))


def test_cli(tmp_path, base):
    cli = CliRunner()
    path = str(write(tmp_path / "p.json", base))
    manifest = str(tmp_path / "manifest.json")
    for args, code in [
        (["controls", "list"], 0),
        (["policy", "validate", path], 0),
        (["inventory", path], 0),
        (["govern", path, "--evidence-output", manifest], 1),
        (["controls", "test", path, "--control", "CHG01"], 1),
        (["audit", path], 1),
        (["maturity", path], 1),
        (["evidence", "verify", manifest, "--policy", path], 0),
        (["audit", path, "--start", "invalid"], 2),
        (["audit", path, "--domain", "missing"], 2),
    ]:
        result = cli.invoke(app, [*args, "--format", "json"])
        assert result.exit_code == code, (args, result.output, result.exception)
        assert json.loads(result.output)


def test_schema_and_starter(tmp_path):
    root = Path(__file__).resolve().parents[1]
    assert (
        json.loads((root / "schemas/governance-v1.json").read_text()) == Policy.model_json_schema()
    )
    text = (
        (root / "docs/governance.md").read_text(encoding="utf8").split("```yaml")[1].split("```")[0]
    )
    path = tmp_path / "governance.yaml"
    path.write_text(text, encoding="utf8")
    report = RAGGuard.govern(path)
    assert "deployment_condition" in report.blockers
    assert "assessment_coverage" in report.blockers
    assert report.deployment_condition == "failed"
    assert report.manifest.verify()


def test_rubric_and_nonduplicated_history(tmp_path, base):
    settings = base["profiles"]["production"]
    settings["weights"] = {"change_management": 3}
    base["evidence"] = [submission(tmp_path), submission(tmp_path, "operation")]
    path = write(tmp_path / "p.json", base)
    report = RAGGuard.govern(path)
    assert report.maturity["overall"]["weighted_effectiveness"] == pytest.approx(3 / 25)
    assert report.maturity["domains"]["change_management"]["applicable"] == 2
    period = TODAY - timedelta(days=20)
    older = submission(tmp_path, "operation", 15)
    old_path = tmp_path / older["path"]
    old_path.write_text((tmp_path / base["evidence"][1]["path"]).read_text())
    base["evidence"].append(older)
    assert row(RAGGuard.govern(write(path, base), start=period)).operation != "effective"
    old_path.write_text("different ticket")
    filtered = RAGGuard.govern(path, start=period, controls=["CHG01"])
    assert filtered.maturity["overall"]["level"] == "monitored"
    assert filtered.blockers == ["limited_scope"]
    base["evidence"].append(submission(tmp_path, "improvement"))
    improved = RAGGuard.govern(write(path, base), start=period, controls=["CHG01"])
    assert improved.maturity["overall"]["level"] == "continuously_improved"


def test_review_scope_and_change_detection(tmp_path, base):
    base["models"] = [
        {"role": "generation", "identifier": "x", "provider": "local", "revision": "17"}
    ]
    settings = base["profiles"]["production"]
    settings.update(approved_models=["x"], approved_providers=["local"], required=["MOD01"])
    path = write(tmp_path / "p.json", base)
    runner = AssuranceRunner(path)
    prior = runner.run()
    assert row(prior, "MOD01").technical == "passed"
    assert row(prior, "MOD01").policy == "failed"
    assert prior.mappings[-1]["alignment"] == "applicability_not_established"
    base["system"].update(
        jurisdiction="EU",
        organization_role="deployer",
        high_risk=True,
        environment="production",
        geography=["France"],
    )
    base["models"][0]["identifier"] = "unreviewed"
    report = RAGGuard.govern(write(path, base), previous=prior)
    assert row(report, "MOD01").technical == "failed"
    assert report.mappings[-1]["alignment"] == "candidate_for_legal_review"
    assert "CHG01" in report.changes["models"]
    with pytest.raises(ConfigurationError):
        runner.run()


def test_invalid_policy_is_safe(tmp_path, base):
    path = tmp_path / "p.yaml"
    path.write_text("version: 1\\nsystem: !!python/object/apply:os.system [do-not-run]")
    with pytest.raises(ConfigurationError):
        read_policy(path)
    base["profiles"]["production"]["thresholds"] = {"bogus_metric": 1}
    with pytest.raises(ConfigurationError):
        read_policy(write(path, base))
    base["profiles"]["production"]["thresholds"] = {}
    base["evidence"] = [submission(tmp_path)]
    base["evidence"][0]["sampling"] = {"size": 10, "population": 3, "method": "review"}
    with pytest.raises(ConfigurationError):
        read_policy(write(path, base))
