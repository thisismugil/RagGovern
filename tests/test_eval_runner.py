import asyncio
import json

import pytest
import yaml
from typer.testing import CliRunner

from ragguard import RAGGuard
from ragguard.cli import app
from ragguard.evaluation import (
    AdapterSpec,
    Budget,
    Case,
    EvaluationRunner,
    Response,
    Suite,
    load_suite,
    read_baseline,
)
from ragguard.exceptions import ConfigurationError

CLI = CliRunner()


def make_runner(evaluation_dir, **updates):
    spec = load_suite(evaluation_dir / "suite.yaml").model_dump()
    return EvaluationRunner(Suite.model_validate({**spec, **updates}), base=evaluation_dir)


def test_approved_baseline_and_changed_answer(tmp_path, evaluation_dir):
    r = RAGGuard.evaluate(evaluation_dir / "suite.yaml", offline=True)
    r.assert_passed()
    assert r.aggregates["citation_correctness"].mean == pytest.approx(2 / 3)
    assert r.aggregates["recall_at_k"].mean == 1
    path = tmp_path / "baseline.json"
    r.approve(path)
    baseline = read_baseline(path)
    comparison = make_runner(evaluation_dir).run(baseline=baseline).comparison
    assert all(c.status == "stable" for c in comparison.changes)
    traces = json.loads((evaluation_dir / "trace.json").read_text())
    traces["rows"][0]["response"]["citations"] = ["wrong"]
    path = tmp_path / "changed.json"
    path.write_text(json.dumps(traces))
    current = make_runner(evaluation_dir, adapter={"kind": "trace", "target": str(path)}).run(
        baseline=baseline
    )
    change = next(c for c in current.comparison.changes if c.metric == "citation_correctness")
    assert (
        change.status == "regressed"
        and change.delta == pytest.approx(-1 / 3)
        and change.newly_failing == ["audit"]
    )
    assert current.comparison.warnings and len(current.violations) == 2
    with pytest.raises(AssertionError):
        current.assert_passed()
    incompatible = make_runner(evaluation_dir, k=2).run(baseline=baseline)
    assert not incompatible.comparison.compatible and not incompatible.comparison.changes
    incompatible = make_runner(evaluation_dir, sample=2).run(baseline=baseline)
    assert not incompatible.comparison.compatible
    short = make_runner(evaluation_dir, minimum_samples=4).run(baseline=baseline)
    assert all(c.status == "insufficient" for c in short.comparison.changes)


def test_replay_absent_is_unassessed_and_default_privacy(tmp_path, evaluation_dir):
    r = make_runner(evaluation_dir, repeats=2).run(output_dir=tmp_path / "public")
    assert r.aggregates["map"].missing == 3 and r.aggregates["map"].measured == 3
    assert r.violations and not (tmp_path / "public/traces.json").exists()
    assert (
        "Private reference for audit" not in r.model_dump_json()
        and "Test query for audit" not in r.model_dump_json()
    )
    with pytest.raises(ConfigurationError):
        r.approve(tmp_path / "b.json")
    masked = make_runner(evaluation_dir, retention={"mask": ["query", "answer", "documents"]})
    masked.run(output_dir=tmp_path / "debug", retain_traces=True)
    raw = (tmp_path / "debug/traces.json").read_text()
    assert (
        "[REDACTED]" in raw
        and "Private reference for audit" not in raw
        and "Test query for audit" not in raw
    )
    with pytest.raises(ConfigurationError):
        masked.run(output_dir=tmp_path / "debug")


def test_real_callable_requires_opt_in_and_gates(evaluation_dir):
    with pytest.raises(ConfigurationError):
        RAGGuard.evaluate(evaluation_dir / "live.yaml")
    r = RAGGuard.evaluate(evaluation_dir / "live.yaml", allow_runtime=True)
    r.assert_passed()
    assert r.samples[0].mode == "white_box" and r.aggregates["latency_ms"].mean >= 0
    with pytest.raises(ConfigurationError):
        RAGGuard.evaluate(evaluation_dir / "live.yaml", offline=True, allow_runtime=True)


def test_registered_concurrency_repeat_stability_and_timeout(evaluation_dir):
    class Client:
        active = peak = 0

        async def execute(self, request, repeat):
            self.active += 1
            self.peak = max(self.active, self.peak)
            try:
                await asyncio.sleep(0.03)
                return Response(answer="one" if repeat < 3 else "two")
            finally:
                self.active -= 1

    client = Client()
    s = Suite(
        version=1,
        dataset=evaluation_dir / "golden.json",
        adapter=AdapterSpec(kind="registered", target="test"),
        metrics=["consistency", "exact_match"],
        repeats=3,
        budget=Budget(concurrency=2, requests_per_second=100),
    )
    r = EvaluationRunner(s, adapter=client).run(allow_runtime=True)
    assert client.peak == 2 and all(row.mode == "black_box" for row in r.samples)
    assert r.aggregates["consistency"].mean == pytest.approx(1 / 3)
    case = Case(case_id="x", query="q", expected_answer="one")
    fast = s.model_copy(
        update={
            "budget": Budget(timeout_s=0.005, retries=2),
            "metrics": ["timeout_rate", "exact_match"],
            "repeats": 1,
        }
    )
    r = EvaluationRunner(fast, adapter=client).run_case(case, allow_runtime=True)
    assert (
        r.execution["requests"] == 1
        and r.aggregates["timeout_rate"].mean == 1
        and r.aggregates["exact_match"].missing == 1
    )


def test_work_budgets_and_offline_judges(evaluation_dir):
    r = make_runner(evaluation_dir, budget={"max_requests": 1}).run()
    assert r.execution["requests"] == 1 and r.aggregates["mrr"].skipped == 2
    mock = {"backend": "mock", "model": "unit"}
    r = make_runner(
        evaluation_dir,
        metrics=["faithfulness", "semantic_similarity", "refusal_appropriateness"],
        thresholds={},
        regression_tolerance={},
        judge=mock,
        embedding=mock,
    ).run(offline=True)
    assert r.execution["simulated_evaluator"] and r.aggregates["faithfulness"].mean == 0.5
    assert r.aggregates["semantic_similarity"].mean == pytest.approx(1)
    assert r.aggregates["refusal_appropriateness"].missing == 3
    costly = make_runner(
        evaluation_dir,
        metrics=["answer_relevance"],
        thresholds={},
        regression_tolerance={},
        judge={"backend": "openai", "model": "m", "endpoint": "https://example.com"},
        budget={"max_cost_usd": 0, "per_request_ceiling_usd": 0.01},
    )
    with pytest.raises(ConfigurationError):
        costly.run(offline=True)
    assert costly.run(allow_provider=True).aggregates["answer_relevance"].skipped == 3


def test_retry_malformed_judge_and_error_privacy(evaluation_dir):
    class Judge:
        count = 0

        async def complete(self, system, data):
            self.count += 1
            if self.count == 2:
                return (
                    '{"grade":4,"confidence":"high","summary":"supported","evidence_indices":[0]}'
                )
            return "secret-canary"

    spec = make_runner(
        evaluation_dir,
        metrics=["faithfulness"],
        thresholds={},
        regression_tolerance={},
        judge={"backend": "mock", "model": "test", "retries": 1},
        budget={"requests_per_second": 100},
    ).suite
    j = Judge()
    engine = EvaluationRunner(spec, base=evaluation_dir, judge=j)
    with pytest.raises(ConfigurationError):
        engine.run()
    r = engine.run(allow_provider=True)
    assert r.aggregates["faithfulness"].errors == 2 and r.aggregates["faithfulness"].measured == 1
    assert j.count == 6 and "secret-canary" not in r.model_dump_json()


def test_cli_lifecycle_and_held_out_validation(tmp_path, evaluation_dir):
    suite = str(evaluation_dir / "suite.yaml")

    def invoke(*args):
        return CLI.invoke(app, list(args))

    assert invoke("metrics", "list", "--format", "json").exit_code == 0
    assert (
        json.loads(
            invoke(
                "dataset", "validate", str(evaluation_dir / "golden.json"), "--format", "json"
            ).stdout
        )["cases"]
        == 3
    )
    plan = invoke("evaluate", str(evaluation_dir / "live.yaml"), "--dry-run")
    assert plan.exit_code == 0 and json.loads(plan.stdout)["live_target"]
    path = str(tmp_path / "approved.json")
    assert invoke("evaluate", suite, "--offline", "--approve-baseline", path).exit_code == 0
    result = invoke("evaluate", suite, "--baseline", path, "--format", "json")
    assert result.exit_code == 0 and json.loads(result.stdout)["comparison"]["compatible"]
    result = invoke("benchmark", suite, "--format", "json")
    assert json.loads(result.stdout)["aggregates"]["latency_ms"]["percentiles"]["p50"] == 50
    assert invoke("evaluate", suite, "--split", "held_out").exit_code == 2
    assert invoke("evaluate", str(evaluation_dir / "live.yaml")).exit_code == 2
    spec = load_suite(evaluation_dir / "suite.yaml").model_dump(mode="json")
    spec["dataset"] = str(evaluation_dir / "golden.json")
    spec["adapter"]["target"] = str(evaluation_dir / "trace.json")
    spec["thresholds"]["citation_correctness"] = 0.9
    policy = tmp_path / "suite.yaml"
    policy.write_text(yaml.safe_dump(spec))
    assert invoke("evaluate", str(policy)).exit_code == 1
    spec["adapter"] = {"kind": "python", "target": "fixture.py:answer"}
    (tmp_path / "fixture.py").write_text("def answer(q): raise RuntimeError('private-exception')")
    policy.write_text(yaml.safe_dump(spec))
    failed = invoke("evaluate", str(policy), "--allow-runtime", "--format", "json")
    assert failed.exit_code == 3 and "private-exception" not in failed.output
    result = invoke("evaluate", suite, "--metric", "mrr", "--sample", "1", "--format", "json")
    assert list(json.loads(result.stdout)["aggregates"]) == ["mrr"]
