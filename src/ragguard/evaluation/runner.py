"""Orchestrate explicit observations, scoring, budgets and quality gates."""

import asyncio
from collections import Counter, defaultdict
from pathlib import Path
from time import monotonic, perf_counter
from typing import Any

from ragguard.exceptions import ConfigurationError

from .adapters import NoObservation, RuntimeClient, TraceAdapter, callable_pool, runtime_client
from .budget import Exhausted, Ledger
from .contracts import Case, Dataset, Request, Response, Split, Suite
from .data import fingerprint, load_dataset, load_suite, select
from .metrics import METRICS, Score, deterministic, measured, missing, tokens
from .providers import (
    RUBRIC_VERSION,
    EmbeddingProvider,
    JudgeProvider,
    cosine,
    judge_input,
    judge_score,
    provider,
)
from .report import (
    Baseline,
    EvaluationReport,
    Sample,
    access_mode,
    aggregate,
    compare,
    meets,
    now,
    ranking_distribution,
    safe_id,
    sanitized,
    save,
)


class EvaluationRunner:
    def __init__(
        self,
        suite: Suite,
        *,
        base: Path = Path("."),
        adapter: RuntimeClient | None = None,
        judge: JudgeProvider | None = None,
        embedding: EmbeddingProvider | None = None,
    ) -> None:
        self.suite, self.base = suite, base
        self.adapter, self.judge, self.embedding = adapter, judge, embedding
        unknown = set(suite.metrics) - METRICS.keys()
        if unknown:
            raise ConfigurationError("Unknown metric; use ragguard metrics list.")
        for key, threshold in suite.thresholds.items():
            unit = METRICS[key].unit
            if (
                unit == "score"
                and not 0 <= threshold <= 1
                or unit == "cosine"
                and not -1 <= threshold <= 1
                or unit not in {"score", "cosine"}
                and threshold < 0
            ):
                raise ConfigurationError("Threshold outside metric range.")
        if suite.repeats < 2 and "consistency" in suite.thresholds:
            raise ConfigurationError("A consistency gate needs at least two repeats.")

    @classmethod
    def from_file(cls, path: Path, **kwargs: Any) -> "EvaluationRunner":
        return cls(load_suite(path), base=path.resolve().parent, **kwargs)

    def dataset(self) -> Dataset:
        s = self.suite
        return select(load_dataset(self.base / s.dataset), s.category, s.split, s.sample, s.seed)

    def plan(self, dataset: Dataset | None = None) -> dict[str, Any]:
        data = dataset or self.dataset()
        return {
            "dry_run": True,
            "cases": len(data.cases),
            "observations": len(data.cases) * self.suite.repeats,
            "metrics": self.suite.metrics,
            "adapter": self.suite.adapter.kind,
            "split": data.split,
            "budget": self.suite.budget.model_dump(),
            "live_target": self.suite.adapter.kind != "trace",
        }

    def run(self, **kwargs: Any) -> EvaluationReport:
        return asyncio.run(self.run_async(**kwargs))

    def run_case(
        self, case: Case, *, split: Split = "development", **kwargs: Any
    ) -> EvaluationReport:
        data = Dataset(
            version=1,
            dataset_version="sdk-case",
            split=split,
            origin="imported",
            cases=[case],
        )
        return self.run(dataset=data, **kwargs)

    async def run_async(
        self,
        *,
        dataset: Dataset | None = None,
        allow_runtime: bool = False,
        allow_provider: bool = False,
        offline: bool = False,
        baseline: Baseline | None = None,
        output_dir: Path | None = None,
        retain_traces: bool = False,
    ) -> EvaluationReport:
        s = self.suite
        data = (
            self.dataset()
            if dataset is None
            else select(dataset, s.category, s.split, s.sample, s.seed)
        )
        if len(data.cases) * s.repeats > 100000:
            raise ConfigurationError("Selected workload exceeds 100000 observations.")
        if s.adapter.kind != "trace" and (offline or not allow_runtime):
            raise ConfigurationError(
                "Live evaluation requires allow_runtime; offline mode accepts trace replay."
            )
        use_judge = any(METRICS[n].method == "judge" for n in s.metrics)
        use_embed = "semantic_similarity" in s.metrics
        live_judge = use_judge and (
            self.judge is not None or s.judge is not None and s.judge.backend != "mock"
        )
        live_embed = use_embed and (
            self.embedding is not None or s.embedding is not None and s.embedding.backend != "mock"
        )
        if (live_judge or live_embed) and (offline or not allow_provider):
            raise ConfigurationError("External or registered evaluators require allow_provider.")
        if self.judge and not s.judge or self.embedding and not s.embedding:
            raise ConfigurationError(
                "Registered evaluators require a versioned model specification."
            )
        if retain_traces and output_dir is None:
            raise ConfigurationError("Trace retention requires an output directory.")
        if output_dir is not None and output_dir.exists():
            raise ConfigurationError("Choose a new evaluation output directory.")
        client = runtime_client(
            s.adapter, self.base, allow_runtime, s.budget.timeout_s, self.adapter
        )
        judge = self.judge or (provider(s.judge) if use_judge and s.judge else None)
        embed = self.embedding or (provider(s.embedding) if use_embed and s.embedding else None)
        live = s.adapter.kind != "trace"
        ledger = Ledger(s.budget)
        started = now()
        traces = []
        answers: dict[str, list[tuple[int, str]]] = defaultdict(list)

        async def score(name: str, c: Case, r: Response) -> Score:
            method = METRICS[name].method
            if method == "repeat":
                return missing("Requires repeated successful answers.")
            if method not in {"embedding", "judge"}:
                return deterministic(name, c, r, s.k, s.pricing)
            if r.error:
                return missing("No successful target response.")
            try:
                if method == "judge":
                    prompt = judge_input(name, c, r)
                    if not prompt or not judge or not s.judge:
                        return missing("Evaluator or required reference/context is unavailable.")
                    if len(prompt[1]) > 128000:
                        return missing("Evidence exceeds evaluator input limit.")
                    return await ledger.run(
                        lambda: judge_score(judge, prompt),
                        live=live_judge,
                        retries=s.judge.retries,
                        timeout=s.judge.timeout_s,
                    )
                if not embed or not s.embedding or r.answer is None or c.expected_answer is None:
                    return missing("Embedding model, reference and answer required.")
                if s.embedding.backend == "anthropic" and not self.embedding:
                    return missing("This provider has no native embedding model.")
                texts = [r.answer, c.expected_answer]

                async def similarity() -> Score:
                    a, b = await embed.embed(texts)
                    return measured(cosine(a, b), "Embedding cosine similarity proxy.", "medium")

                return await ledger.run(
                    similarity,
                    live=live_embed,
                    retries=s.embedding.retries,
                    timeout=s.embedding.timeout_s,
                )
            except Exhausted:
                return Score(status="skipped", reason="Execution budget exhausted.")
            except ConfigurationError:
                raise
            except Exception:
                return Score(
                    status="error", reason="Evaluator failed or returned an invalid output."
                )

        async def observe(c: Case, rep: int) -> Sample:
            req = Request(case_id=c.case_id, query=c.query, filters=c.filters)
            timestamp = now()

            async def request() -> Response:
                begin = perf_counter()
                res = Response.model_validate(await client.execute(req, rep))
                if live and res.latency_ms is None:
                    res = res.model_copy(update={"latency_ms": (perf_counter() - begin) * 1000})
                return res

            try:
                r = await ledger.run(
                    request, live=live, retries=s.budget.retries, timeout=s.budget.timeout_s
                )
            except (Exhausted, NoObservation) as e:
                absent = isinstance(e, NoObservation)
                return Sample(
                    case_id=safe_id(c.case_id),
                    repeat=rep,
                    timestamp=timestamp,
                    mode="unavailable",
                    status="not_assessed" if absent else "skipped",
                    scores={
                        n: Score(
                            status="not_assessed" if absent else "skipped",
                            reason="Matching trace observation unavailable."
                            if absent
                            else "Execution budget exhausted.",
                        )
                        for n in s.metrics
                    },
                )
            except TimeoutError:
                r = Response(error="timeout")
            except ConfigurationError:
                raise
            except Exception:
                r = Response(error="application_error")
            scores = {n: await score(n, c, r) for n in s.metrics}
            case_id = safe_id(c.case_id)
            if r.answer is not None and r.error is None and "consistency" in s.metrics:
                answers[case_id].append((rep, fingerprint(tokens(r.answer))))
            if retain_traces:
                trace_request, trace_response = req.model_dump(), r.model_dump()
                for key in s.retention.mask:
                    if key == "query":
                        trace_request[key] = "[REDACTED]"
                    elif key == "filters":
                        trace_request[key] = {}
                    elif key == "model_metadata":
                        trace_response[key] = {}
                    else:
                        trace_response[key] = None
                traces.append(
                    sanitized({"request": trace_request, "repeat": rep, "response": trace_response})
                )
            return Sample(
                case_id=case_id,
                repeat=rep,
                timestamp=timestamp,
                mode=access_mode(r),
                status="timeout" if r.error == "timeout" else "error" if r.error else "ok",
                evidence_hash=fingerprint(
                    {"request": req.model_dump(), "response": r.model_dump()}
                ),
                model=safe_id(r.model) if r.model else None,
                usage=r.usage,
                document_count=len(r.documents) if r.documents is not None else None,
                stage_ms={safe_id(key): value for key, value in r.stages.items()},
                ranking_scores=[d.score for d in r.documents[: s.k]]
                if r.documents is not None
                else None,
                scores=scores,
            )

        jobs = iter((case, i) for case in data.cases for i in range(1, s.repeats + 1))
        samples: list[Sample] = []

        async def worker() -> None:
            for c, i in jobs:
                samples.append(await observe(c, i))

        with callable_pool(s.budget.concurrency):
            try:
                async with asyncio.TaskGroup() as group:
                    for _ in range(min(s.budget.concurrency, len(data.cases) * s.repeats)):
                        group.create_task(worker())
            except* ConfigurationError as errors:
                raise ConfigurationError(str(errors.exceptions[0])) from None
        samples.sort(key=lambda x: (x.case_id, x.repeat))
        if "consistency" in s.metrics:
            for row in samples:
                group_values = answers[row.case_id]
                if len(group_values) == s.repeats and s.repeats >= 2:
                    counts = Counter(h for _, h in group_values)
                    value = sum(n * (n - 1) for n in counts.values()) / (
                        s.repeats * (s.repeats - 1)
                    )
                    row.scores["consistency"] = measured(
                        value, "Pairwise normalized-answer agreement across repeats."
                    )
        aggregates = {n: aggregate(samples, n) for n in s.metrics}
        violations = []
        for n, limit in s.thresholds.items():
            a = aggregates[n]
            if a.mean is None or a.cases < s.minimum_samples or a.measured != len(samples):
                violations.append(n + ": insufficient measured evidence")
            elif not meets(n, a.mean, limit):
                condition = "at most" if METRICS[n].lower_better else "at least"
                violations.append(f"{n}: measured {a.mean:.4g}, required {condition} {limit:g}")
        versions = {n: METRICS[n].version for n in s.metrics}
        if any(METRICS[n].method == "judge" for n in s.metrics):
            versions["judge_rubric"] = RUBRIC_VERSION
        evaluator = {
            key: spec.model_dump() if spec else None
            for key, spec in (("judge", s.judge), ("embedding", s.embedding))
        }
        report = EvaluationReport(
            timestamp=started,
            dataset_version=safe_id(data.dataset_version),
            dataset_hash=fingerprint(data.model_dump(mode="json")),
            split=data.split,
            origin=data.origin,
            reviewed=data.reviewed,
            adapter_kind=s.adapter.kind,
            adapter_hash=fingerprint(
                [
                    s.adapter.model_dump(),
                    client.fingerprint if isinstance(client, TraceAdapter) else None,
                ]
            ),
            adapter_revision=safe_id(s.adapter.revision),
            evaluator_hash=fingerprint(
                [
                    versions,
                    evaluator,
                    bool(self.judge),
                    bool(self.embedding),
                    s.k,
                    s.repeats,
                    s.model_dump(mode="json")["pricing"],
                ]
            ),
            evaluator_models={
                key: f"{spec.backend}/{safe_id(spec.model)}@{safe_id(spec.revision)}"
                for key, spec in (("judge", s.judge), ("embedding", s.embedding))
                if spec
            },
            metric_versions=versions,
            definitions={n: METRICS[n] for n in s.metrics},
            execution={
                "cases": len(data.cases),
                "observations": len(samples),
                "repeats": s.repeats,
                "k": s.k,
                "seed": s.seed,
                "scores_by_rank": ranking_distribution(samples),
                "budget": s.budget.model_dump(),
                "requests": ledger.requests,
                "reserved_usd": ledger.reserved,
                "elapsed_s": monotonic() - ledger.started,
                "observation_statuses": dict(Counter(row.status for row in samples)),
                "replay": not live,
                "simulated_evaluator": (
                    use_judge
                    and self.judge is None
                    and s.judge is not None
                    and s.judge.backend == "mock"
                )
                or (
                    use_embed
                    and self.embedding is None
                    and s.embedding is not None
                    and s.embedding.backend == "mock"
                ),
            },
            samples=samples,
            aggregates=aggregates,
            thresholds=s.thresholds,
            violations=violations,
        )
        if baseline:
            diff = compare(baseline.report, report, s.regression_tolerance, s.minimum_samples)
            if not diff.compatible:
                violations.append("Incompatible baseline")
            for change in diff.changes:
                if change.metric in s.regression_tolerance and (
                    change.status in {"regressed", "insufficient"} or change.newly_failing
                ):
                    violations.append(change.metric + ": baseline gate failed")
            report = report.model_copy(update={"comparison": diff, "violations": violations})
        if output_dir:
            try:
                output_dir.mkdir(parents=True, exist_ok=False)
            except OSError:
                raise ConfigurationError("Cannot create evaluation output directory.") from None
            save(output_dir / "report.json", report)
            if retain_traces:
                save(
                    output_dir / "traces.json",
                    {
                        "version": 1,
                        "rows": sorted(
                            traces, key=lambda x: (x["request"]["case_id"], x["repeat"])
                        ),
                    },
                )
        return report
