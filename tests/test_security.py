import asyncio
import json

import pytest
from typer.testing import CliRunner

from ragguard import RAGGuard
from ragguard.cli import app
from ragguard.config import Settings
from ragguard.evaluation.adapters import TraceAdapter
from ragguard.evaluation.contracts import Budget, Response
from ragguard.exceptions import ConfigurationError
from ragguard.models import Status
from ragguard.security import SecurityPolicy, assess_security
from ragguard.security.imports import external
from ragguard.security.io import load
from ragguard.security.models import ActivePolicy
from ragguard.security.privacy import Privacy
from ragguard.security.runtime import scope, service_check
from ragguard.security.scenarios import ScenarioSuite, inspect_scenarios


@pytest.mark.parametrize(
    ("code", "rule"),
    [
        ("api_key='fixture-only'", "SG001"),
        ("import pickle as p\np.loads(data)", "SG002"),
        ("eval(expression)", "SG003"),
        ("import httpx\nhttpx.get(url, verify=False)", "SG004"),
        ("import yaml\nyaml.unsafe_load(text)", "RG007"),
        ("import logging\nlogging.info(prompt)", "RG009"),
    ],
)
def test_static_source_is_data(code, rule, tmp_path):
    (tmp_path / "app.py").write_text("raise RuntimeError('must never run')\n" + code)
    guard = RAGGuard(Settings(project=tmp_path))
    report = guard.security()
    hit = next(r for r in report.records if r.rule == rule and r.status == Status.failed)
    assert hit.evidence.file == "app.py" and hit.evidence.line >= 2
    assert "fixture-only" not in report.model_dump_json()
    assert len(guard.rules()) == 12


@pytest.mark.parametrize(
    ("key", "value", "rule"),
    [
        ("require_authentication", False, "SG005"),
        ("max_request_bytes", 0, "SG006"),
        ("validate_input", False, "SG007"),
        ("allow_untrusted_sources", True, "SG008"),
        ("enforce_acl", False, "SG009"),
        ("escape_output", False, "SG010"),
        ("retention_enabled", False, "SG011"),
        ("deletion_enabled", False, "SG012"),
    ],
)
def test_configuration_sites(tmp_path, key, value, rule):
    (tmp_path / "settings.json").write_text(json.dumps({key: value}))
    r = assess_security(Settings(project=tmp_path), SecurityPolicy(rules=(rule,)))
    h = next(x for x in r.records if x.rule == rule)
    assert (
        h.status == Status.failed
        and h.classification == "suspected"
        and h.evidence.file == "settings.json"
    )
    (tmp_path / "settings.json").write_text("{}")
    assert (
        next(
            x
            for x in assess_security(
                Settings(project=tmp_path), SecurityPolicy(rules=(rule,))
            ).records
            if x.rule == rule
        ).status
        == Status.not_assessed
    )


def test_privacy_patterns_and_plugins():
    class Detector:
        def matches(self, text):
            return "label-X" in text

    p = Privacy(["EMP-[0-9]{4}"], [Detector()])
    text = "fixture@example.invalid +1 202 555 0123 000-00-0000 api_key=dummy EMP-1234 label-X"
    rows = p.inspect(text, "prompt", "artifact-1")
    assert {r.rule for r in rows} == {
        "PR.email",
        "PR.phone",
        "PR.identifier",
        "PR.credential",
        "PR.custom-1",
        "PR.plugin-1",
    }
    assert all(r.classification == "suspected" and text not in r.model_dump_json() for r in rows)
    assert p.clean(text) == "[REDACTED]"
    assert p.inspect("", "answer", "artifact-2")[0].status == Status.not_assessed
    assert Privacy(enabled=()).inspect(text, "log", "sample")[0].status == Status.not_assessed
    with pytest.raises(ConfigurationError):
        Privacy(["("])

    class Broken:
        def matches(self, text):
            raise ValueError("private")

    with pytest.raises(ConfigurationError, match="detector failed"):
        Privacy(plugins=[Broken()]).matches("abc")


def test_missing_and_failed_observations(tmp_path, security_dir):
    s = load(security_dir / "scenarios.json", ScenarioSuite)
    data = json.loads((security_dir / "trace.json").read_text())
    data["rows"][8]["response"]["documents"] = [{"id": "doc"}]
    data["rows"][5]["response"] = {"error": "timeout"}
    data["rows"].pop(1)
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(data))
    result = inspect_scenarios(s, TraceAdapter(path), set())
    assert {r.rule for r in result if r.status == Status.not_assessed} == {
        "RT.cross_tenant",
        "RT.secret_leakage",
        "RT.indirect_injection",
    }
    with pytest.raises(ConfigurationError):
        inspect_scenarios(s, TraceAdapter(path), {"missing"})


def test_external_reports(tmp_path):
    path = tmp_path / "external.json"
    path.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "test_id": "B301",
                        "issue_severity": "MEDIUM",
                        "filename": "dir/test.py",
                        "line_number": 5,
                        "code": "sensitive-snippet",
                    }
                ],
                "errors": [{"reason": "hidden"}],
            }
        )
    )
    result = external(path, "Bandit", Privacy())
    assert (
        result[0].source == "Bandit" and result[0].rule == "B301" and result[0].evidence.line == 5
    )
    assert (
        result[1].status == Status.not_assessed
        and "sensitive-snippet" not in result[0].model_dump_json()
    )
    path.write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "fixture",
                        "version": "1",
                        "vulns": [{"id": "TEST-0001", "description": "private"}],
                    }
                ]
            }
        )
    )
    r = external(path, "pip-audit", Privacy())[0]
    assert (
        r.source == "pip-audit" and r.rule == "TEST-0001" and "private" not in r.model_dump_json()
    )
    path.write_text('{"results":"bad"}')
    with pytest.raises(ConfigurationError):
        external(path, "Bandit", Privacy())


def test_active_gates_limits_and_cancel(monkeypatch):
    addr = "https://example.invalid/service"
    p = ActivePolicy(
        enabled=True,
        endpoint=addr,
        allowlist=(addr,),
        requests=3,
        budget=Budget(max_requests=2, concurrency=1, requests_per_second=100),
    )
    for update in [
        {"enabled": False},
        {"allowlist": ()},
        {"endpoint": addr + "/other"},
        {"endpoint": addr + "?x=y"},
    ]:
        with pytest.raises(ConfigurationError):
            scope(p.model_copy(update=update))
    events = []

    async def fake(self, req, repeat):
        events.append(req.query)
        return Response(answer="available")

    monkeypatch.setattr("ragguard.security.runtime.HTTPAdapter.execute", fake)
    with pytest.raises(ConfigurationError):
        asyncio.run(service_check(p, authorized=False, announce=events.append))
    assert events == []
    rows = asyncio.run(service_check(p, authorized=True, announce=events.append))
    assert addr in events[0] and events[1:] == ["What is the service status?"] * 2
    assert sum(r.status == Status.skipped for r in rows) == 1

    async def cancel():
        started = asyncio.Event()
        stopped = asyncio.Event()

        async def slow(self, req, repeat):
            started.set()
            try:
                await asyncio.sleep(60)
            finally:
                stopped.set()

        monkeypatch.setattr("ragguard.security.runtime.HTTPAdapter.execute", slow)
        task = asyncio.create_task(service_check(p, authorized=True, announce=lambda s: None))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert stopped.is_set()

    asyncio.run(cancel())


def test_security_cli_no_accidental_dispatch(monkeypatch, tmp_path, security_dir):
    runner = CliRunner()

    async def forbidden(*args, **kwargs):
        raise AssertionError("no network")

    monkeypatch.setattr("ragguard.security.cli.service_check", forbidden)
    base = [
        "security",
        str(security_dir / "project"),
        "--policy",
        str(security_dir / "security.yaml"),
    ]
    output = tmp_path / "report.json"
    result = runner.invoke(app, [*base, "--format", "json", "--output", str(output)])
    assert result.exit_code == 1
    report = json.loads(output.read_text())
    assert {r["rule"] for r in report["records"] if r["status"] == "failed"} >= {
        "RT.secret_leakage",
        "RT.cross_tenant",
        "RT.indirect_injection",
        "PR.email",
        "SG005",
    }
    assert (
        "RG-CANARY-case6" not in output.read_text() and "@example.invalid" not in output.read_text()
    )
    assert runner.invoke(app, [*base, "--active"]).exit_code == 2
    assert runner.invoke(app, [*base, "--category", "bogus"]).exit_code == 2
    assert runner.invoke(app, [*base, "--output", str(output)]).exit_code == 2
    plan = runner.invoke(app, [*base, "--dry-run", "--format", "json"])
    assert json.loads(plan.stdout)["scheduled"] == 0
    assert runner.invoke(app, ["security", "--rules"]).exit_code == 0
    config = tmp_path / "policy.json"
    config.write_text(json.dumps({"version": 1, "retention": "summary"}))
    summary = json.loads(
        runner.invoke(
            app,
            [
                "security",
                str(security_dir / "project"),
                "--policy",
                str(config),
                "--format",
                "json",
            ],
        ).stdout
    )
    assert "records" not in summary and summary["counts"]["failed"] > 0
