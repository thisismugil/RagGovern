import asyncio
import json

import pytest
from typer.testing import CliRunner

from ragguard.cli import app
from ragguard.config import Settings
from ragguard.evaluation.contracts import Budget
from ragguard.exceptions import ConfigurationError
from ragguard.models import Status
from ragguard.risk import RiskPolicy, assess
from ragguard.security import ActivePolicy, SecurityPolicy, assess_security, service_check
from ragguard.security.io import load


def test_active_preview_and_timeout(monkeypatch, tmp_path):
    url = "http://127.0.0.1:8080/query"
    policy = ActivePolicy(
        enabled=True, endpoint=url, allowlist=(url,), budget=Budget(timeout_s=0.01)
    )
    path = tmp_path / "policy.json"
    path.write_text(SecurityPolicy(active=policy).model_dump_json())

    async def slow(self, req, repeat):
        await asyncio.sleep(30)

    monkeypatch.setattr("ragguard.security.runtime.HTTPAdapter.execute", slow)
    cli = CliRunner().invoke(
        app,
        [
            "security",
            str(tmp_path),
            "--active",
            "--policy",
            str(path),
            "--dry-run",
            "--format",
            "json",
        ],
    )
    assert cli.exit_code == 0 and json.loads(cli.stdout)["endpoint"] == url
    rows = asyncio.run(service_check(policy, authorized=True, announce=lambda s: None))
    assert len(rows) == 1 and rows[0].status == Status.error
    path.write_text("{}")
    with pytest.raises(ConfigurationError):
        load(path, SecurityPolicy)


def test_scan_reuses_exclusions_and_limits(tmp_path):
    (tmp_path / "do_not_read.py").write_text("eval(data)")
    (tmp_path / "broken.py").write_text("def broken(")
    (tmp_path / "safe.yaml").write_text("tenant_isolation: true")
    result = assess_security(
        Settings(project=tmp_path, exclude=("do_not_read.py",)),
        SecurityPolicy(rules=("SG003", "SG009")),
    )
    assert not any(r.status == Status.failed for r in result.records)
    assert result.diagnostics and result.exit_code(SecurityPolicy(fail_on_unknown=True)) == 1
    (tmp_path / "broken.py").write_text("pass")
    result = assess_security(
        Settings(project=tmp_path, exclude=("do_not_read.py",)), SecurityPolicy(rules=("SG009",))
    )
    assert result.records[-1].rule == "SG009" and result.records[-1].status == Status.passed


def test_owner_rating_escalates_tenant_risk(security_dir):
    base = security_dir
    report = assess_security(
        Settings(project=base / "project"), load(base / "security.yaml", SecurityPolicy), base=base
    )
    register = assess(report, load(base / "risk.yaml", RiskPolicy))
    assert report.counts() == {"failed": 10, "passed": 5, "not_assessed": 9}
    assert len(register.policy_violations) == 1
    row = next(r for r in register.risks if r.id in register.policy_violations)
    assert row.assessment.inherent.score == 20 and row.assessment.residual is None
    assert row.owner.role == "service-owner" and row.framework_references == ["LLM08:2025"]
