import asyncio
import json
from pathlib import Path
from threading import Event
from xml.etree import ElementTree as ET

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from ragguard import RAGGuard
from ragguard.assessment import (
    Assessment,
    AssessmentOrchestrator,
    Plugin,
    Workflow,
    compare,
    discover,
    explain,
    render,
)
from ragguard.assessment.contracts import Update
from ragguard.assessment.orchestrator import selection
from ragguard.assessment.plugins import Measurement
from ragguard.assessment.recommend import roadmap
from ragguard.cli import app
from ragguard.evaluation.adapters import destination, endpoint
from ragguard.exceptions import ConfigurationError
from ragguard.models import Status

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
DEMO = EX / "flawed"


@pytest.fixture(scope="module")
def run():
    return RAGGuard.assess(DEMO, EX / "assessment.yaml")


def test_full(run):
    assert set(run.engines.values()) == {"passed"}, run.diagnostics
    assert run.readiness.outcome == "does_not_meet_configured_gates"
    assert run.readiness.scores["retrieval"].value == 75
    assert "evaluation.recall_at_k" in run.readiness.failed
    assert "CHG01" in run.readiness.missing
    assert run.verify_evidence()
    assert Assessment.model_validate_json(run.model_dump_json()).verify_evidence()
    assert "access" in run.correlations
    assert all(a.evidence and a.retest and a.hypothesis for a in run.plan.actions)
    assert any(a.risks and a.controls for a in run.plan.actions)
    assert len([i for i in run.issues if i.rule.endswith("recall_at_k")]) == 1
    changed = run.results.static.model_copy(update={"results": []})
    assert not run.model_copy(
        update={"results": run.results.model_copy(update={"static": changed})}
    ).verify_evidence()


def test_dependency_selection_and_cancellation():
    assert selection(Workflow(engines=["risk"])) == ["security", "risk"]
    assert selection(Workflow(profile="governance-review")) == ["governance"]
    token = Event()

    def progress(message):
        if message.endswith("evaluation"):
            token.set()

    partial = RAGGuard.assess(DEMO, EX / "assessment.yaml", progress=progress, cancel=token)
    assert partial.results.static and partial.engines["evaluation"] == "skipped"
    assert "evaluation" in partial.readiness.missing
    assert RAGGuard.assess(DEMO, Workflow(time_budget_s=1e-9)).engines["static"] == "skipped"


def test_absent_and_unauthorized(tmp_path):
    empty = RAGGuard.assess(tmp_path, Workflow(profile="comprehensive-assurance"))
    assert empty.exit_code() == 1 and "evaluation" in empty.readiness.missing
    result = RAGGuard.assess(tmp_path, Workflow(engines=["evaluation"], suite=EX / "python.yaml"))
    assert result.engines["evaluation"] == "not_assessed" and result.results.evaluation is None
    assert result.readiness.aggregate is None
    assert result.readiness.outcome == "insufficient_evidence"
    with pytest.raises(ConfigurationError):
        RAGGuard.assess(tmp_path, active=True)
    with pytest.raises(ConfigurationError):
        RAGGuard.assess(tmp_path / "no")
    with pytest.raises(ValidationError):
        Workflow.model_validate({"allow_runtime": True})
    with pytest.raises(ValidationError):
        Workflow(minimum={"security": 101})
    with pytest.raises(ConfigurationError):
        RAGGuard.assess(tmp_path, Workflow(plugins=["disabled"]))


def test_hard_gate_and_unknown(tmp_path):
    result = RAGGuard.assess(
        tmp_path,
        Workflow(engines=["evaluation"], suite=EX / "python.yaml", minimum={"privacy": 10}),
        allow_runtime=True,
    )
    assert result.readiness.aggregate == 100 and result.exit_code() == 1
    assert result.readiness.scores["privacy"].value is None
    assert "privacy.coverage" in result.readiness.missing
    denied = RAGGuard.assess(
        tmp_path,
        Workflow(engines=["evaluation"], suite=EX / "python.yaml", required_controls=["RET01"]),
        allow_runtime=True,
    )
    assert denied.readiness.aggregate == 100 and denied.exit_code() == 1


def test_retest(run, tmp_path):
    tracker = run.plan.tracker()
    key = run.plan.actions[0].id
    tracker.items[key] = Update(status="claimed_fixed", owner="Release manager")
    plan = roadmap(run.scope, run.issues, Workflow(), tracker)
    assert any(a.id == key and a.tracking.status == "claimed_fixed" for a in plan.actions)
    assert compare(run, run).recurring and not compare(run, run).verified_clear
    gone = run.model_copy(update={"issues": [], "checks": {}})
    assert key in compare(run, gone).unverified
    other = run.model_copy(update={"scope": "other"})
    assert not compare(run, other).compatible
    with pytest.raises(ConfigurationError):
        compare(run, other, -1)
    with pytest.raises(ConfigurationError):
        roadmap("other", run.issues, Workflow(), tracker)
    with pytest.raises(ConfigurationError):
        RAGGuard.assess(tmp_path, previous=run)


def test_verified_retest(run):
    issue = next(i for i in run.issues if i.engine == "evaluation")
    checks = {**run.checks, "evaluation." + issue.rule: Status.passed}
    newer = run.model_copy(
        update={"issues": [i for i in run.issues if i.id != issue.id], "checks": checks}
    )
    assert issue.id in compare(run, newer).verified_clear
    scores = dict(run.readiness.scores)
    scores["generation"] = scores["generation"].model_copy(update={"value": 70.0})
    new = run.model_copy(update={"readiness": run.readiness.model_copy(update={"scores": scores})})
    assert compare(run, new, 4).regressions == ["generation"]
    assert not compare(run, new, 5).regressions


def test_rendering(run):
    payload = "<script>alert(1)</script>![x](https://example.org)\x1b"
    bad = run.issues[0].model_copy(update={"issue": payload, "component": "=1+1"})
    modified = run.model_copy(update={"issues": [bad, *run.issues[1:]]})
    for fmt in ("html", "markdown", "text"):
        out = render(modified, fmt)
        assert "Executive summary" in out and "Improvement plan" in out
        if fmt != "text":
            assert "<script>" not in out
    assert "'=1+1" in render(modified, "csv")
    assert "Original reports" not in render(run, "html", executive=True)
    assert "results" not in json.loads(render(run, "json", executive=True))
    assert json.loads(render(run, "sarif"))["runs"][0]["results"]
    assert int(ET.fromstring(render(run, "junit")).attrib["failures"]) > 0
    with pytest.raises(ConfigurationError):
        render(run, "bogus")


def test_cli(run, tmp_path):
    cli = CliRunner()
    dest = tmp_path / "report.json"
    result = cli.invoke(
        app,
        [
            "assess",
            str(DEMO),
            "--workflow",
            str(EX / "assessment.yaml"),
            "--format",
            "json",
            "--output",
            str(dest),
        ],
    )
    assert result.exit_code == 1 and dest.exists(), result.output
    for args in (
        ["report", str(dest), "--format", "junit"],
        ["recommend", str(dest), "--tracker", str(tmp_path / "tracker.json")],
        ["compare", str(dest), str(dest)],
    ):
        result = cli.invoke(app, args)
        assert result.exit_code == 0 and result.stdout
    assert cli.invoke(app, ["assess", str(DEMO), "--profile", "typo"]).exit_code == 2
    assert cli.invoke(app, ["report", str(dest), "--output", str(dest)]).exit_code == 2
    assert RAGGuard.report(run, "json", output=tmp_path / "sdk.json")
    assert RAGGuard.compare(run, run).compatible
    assert RAGGuard.recommend(run) == run.plan


def test_trusted_extension(monkeypatch):
    loaded = []

    class Count:
        def measure(self, report):
            return Measurement(
                status="failed", message="Need more cases", evidence=[report.dataset_hash]
            )

    class Entry:
        def load(self):
            loaded.append(True)
            return lambda: Plugin(api=1, requires=">=0.5", metrics={"count": Count()})

    monkeypatch.setattr("ragguard.assessment.plugins.entry_points", lambda **kw: [Entry()])
    with pytest.raises(ConfigurationError):
        discover(["metric"])
    assert not loaded
    flow = Workflow(plugins=["metric"], engines=["evaluation"], suite=EX / "trace.yaml")
    result = AssessmentOrchestrator(flow).run(DEMO, allow_plugins=True)
    assert "count" in result.readiness.failed
    monkeypatch.setattr(Entry, "load", lambda self: lambda: Plugin(api=2, requires=">=0.5"))
    with pytest.raises(ConfigurationError):
        discover(["metric"], enabled=True)


def test_assistant_requires_independent_authorizations(run):
    class Adviser:
        output = "timeout = 5"

        async def complete(self, system, data):
            assert "fragment" in json.loads(data)
            return json.dumps(
                {
                    "explanation": "Confirm budget.",
                    "priority": "planned",
                    "replacement": self.output,
                }
            )

    p = Adviser()
    action = run.plan.actions[0]

    def call(**kw):
        return asyncio.run(explain(action, p, **kw))

    with pytest.raises(ConfigurationError):
        call()
    with pytest.raises(ConfigurationError):
        call(allow_provider=True, excerpt="x = 1")
    with pytest.raises(ConfigurationError):
        call(allow_provider=True, allow_source=True, excerpt="password = 'private'")
    options = dict(allow_provider=True, allow_source=True, excerpt="timeout = None")
    suggestion = call(**options)
    assert "\n+timeout = 5" in suggestion.review_diff
    assert action.review_diff is None
    p.output = "import os"
    with pytest.raises(ConfigurationError):
        call(**options)


@pytest.mark.parametrize(
    "url",
    [
        "https://169.254.169.254",
        "https://10.0.0.2",
        "https://[::]",
        "https://user@public.example",
        "https://bad:99999",
        "https://public.example\\@internal",
        "https://a b",
    ],
)
def test_endpoint(url):
    with pytest.raises(ConfigurationError):
        endpoint(url)


def test_dns_pin(monkeypatch):
    async def exercise():
        assert await destination("localhost", 8080) == "127.0.0.1"

        async def mixed(*args, **kwargs):
            return [
                (None, None, None, None, ("1.1.1.1", 443)),
                (None, None, None, None, ("10.0.0.1", 443)),
            ]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", mixed)
        with pytest.raises(ConfigurationError):
            await destination("example.org", 443)

    asyncio.run(exercise())
