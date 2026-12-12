"""Command-line entry points for execution, benchmarking and dataset management."""

import asyncio
import json
from pathlib import Path
from typing import Annotated

import typer
from pydantic import TypeAdapter, ValidationError
from rich.console import Console
from rich.table import Table

from ragguard.cli_common import Format, boundary
from ragguard.exceptions import ConfigurationError

from .adapters import TraceAdapter
from .contracts import Document, Suite
from .data import fingerprint, invalid, load_dataset, load_suite, read_text, select
from .metrics import METRICS
from .report import EvaluationReport, read_baseline, save
from .runner import EvaluationRunner
from .synthetic import generate_dataset

PERFORMANCE = (
    "latency_ms",
    "retrieval_ms",
    "generation_ms",
    "success_rate",
    "failure_rate",
    "timeout_rate",
    "token_usage",
    "estimated_cost",
)


def display(report: EvaluationReport) -> None:
    info = report.execution
    console = Console(markup=False, highlight=False)
    console.print("RAG evaluation results", style="bold")
    case_label = "case" if info["cases"] == 1 else "cases"
    observation_label = "observation" if info["observations"] == 1 else "observations"
    console.print(
        f"{info['cases']} {case_label} · {info['observations']} {observation_label} · {report.split} · {report.origin} · "
        + ("trace replay" if info["replay"] else "live execution")
    )
    if info["simulated_evaluator"]:
        console.print("Simulated evaluator scores (mock provider).")
    table = Table("Metric", "Mean", "Measured", "Missing", "Errors", "Skipped")
    latency = any(a.percentiles for a in report.aggregates.values())
    if latency:
        table.add_column("p50 / p95 / p99")
    for name, a in report.aggregates.items():
        unit = METRICS[name].unit
        value = (
            "—"
            if a.mean is None
            else f"{a.mean:.1%}"
            if unit == "score"
            else f"{a.mean:.6g} {unit}"
        )
        label = {
            "mrr": "MRR",
            "map": "MAP",
            "ndcg_at_k": f"nDCG@{info['k']}",
            "token_f1": "Token F1",
        }.get(name)
        table.add_row(
            label or name.replace("_at_k", f"@{info['k']}").replace("_", " ").capitalize(),
            value,
            str(a.measured),
            str(a.missing),
            str(a.errors),
            str(a.skipped),
            *([" / ".join(f"{v:.2f}" for v in a.percentiles.values())] if latency else []),
        )
    console.print(table)
    console.print(
        "Observations: " + ", ".join(f"{k} {v}" for k, v in info["observation_statuses"].items())
    )
    for v in report.violations:
        console.print(v, style="yellow")
        if v.startswith("citation_correctness:"):
            console.print(
                "Review the cited source IDs against the expected citations for each case."
            )
    if report.comparison:
        for warning in report.comparison.warnings:
            console.print(warning, style="yellow")
        for change in report.comparison.changes:
            console.print(
                f"{change.metric}: {change.status}"
                + (f" ({change.delta:+.4g})" if change.delta is not None else "")
                + (
                    f", newly failing: {', '.join(change.newly_failing)}"
                    if change.newly_failing
                    else ""
                )
            )


def evaluate(
    ctx: typer.Context,
    suite: Path,
    metric: Annotated[list[str] | None, typer.Option("--metric")] = None,
    category: str | None = None,
    split: str | None = None,
    sample: int | None = None,
    repeats: int | None = None,
    dry_run: bool = False,
    offline: bool = False,
    allow_runtime: bool = False,
    allow_provider: bool = False,
    format: Format = Format.text,
    output_dir: Path | None = None,
    retain_traces: bool = False,
    baseline: Path | None = None,
    approve_baseline: Path | None = None,
) -> None:
    """Score a dataset with the adapter and budgets declared in SUITE."""
    with boundary(format):
        policy = load_suite(suite)
        values = policy.model_dump()
        selected = metric or list(policy.metrics)
        if ctx.info_name == "benchmark" and not metric:
            selected = list(dict.fromkeys([*selected, *PERFORMANCE]))
        values.update(
            metrics=selected,
            **{
                k: v
                for k, v in {
                    "category": category,
                    "split": split,
                    "sample": sample,
                    "repeats": repeats,
                }.items()
                if v is not None
            },
        )
        for key in ("thresholds", "regression_tolerance"):
            values[key] = {k: v for k, v in values[key].items() if k in selected}
        try:
            policy = Suite.model_validate(values)
        except ValidationError as exc:
            raise invalid(exc, "evaluation options") from None
        runner = EvaluationRunner(policy, base=suite.resolve().parent)
        if dry_run:
            typer.echo(json.dumps(runner.plan(), indent=2))
            return
        result = runner.run(
            offline=offline,
            allow_runtime=allow_runtime,
            allow_provider=allow_provider,
            baseline=read_baseline(baseline) if baseline else None,
            output_dir=output_dir,
            retain_traces=retain_traces,
        )
        if format == Format.json:
            typer.echo(result.model_dump_json(indent=2))
        else:
            display(result)
        if any(s.status in {"error", "timeout"} for s in result.samples) or any(
            a.errors for a in result.aggregates.values()
        ):
            raise typer.Exit(3)
        if (
            result.violations
            or any(s.status == "skipped" for s in result.samples)
            or any(a.skipped for a in result.aggregates.values())
        ):
            raise typer.Exit(1)
        if not any(a.measured for a in result.aggregates.values()):
            raise typer.Exit(1)
        if approve_baseline:
            result.approve(approve_baseline)


def validate(
    dataset: Path,
    category: str | None = None,
    sample: int | None = None,
    seed: int = 0,
    format: Format = Format.text,
) -> None:
    """Validate labels and report dataset identity and coverage."""
    with boundary(format):
        data = select(load_dataset(dataset), category, None, sample, seed)
        info = {
            "valid": True,
            "dataset_version": data.dataset_version,
            "split": data.split,
            "origin": data.origin,
            "reviewed": data.reviewed,
            "cases": len(data.cases),
            "fingerprint": fingerprint(data.model_dump()),
        }
        typer.echo(
            json.dumps(info)
            if format == Format.json
            else f"Valid {data.origin} dataset · {len(data.cases)} cases · {data.split}"
        )


def generate(
    suite: Path,
    sources: Path,
    output: Path,
    count: int = 1,
    seed: int = 0,
    version: str = "1",
    allow_provider: bool = False,
) -> None:
    """Generate unreviewed development cases from a JSON array of source documents."""
    with boundary("text"):
        spec = load_suite(suite)
        if not spec.judge:
            raise ConfigurationError("Specify a generation model in the suite judge configuration.")
        try:
            docs: list[Document] = TypeAdapter(list[Document]).validate_json(read_text(sources))
        except ValidationError as exc:
            raise invalid(exc, "source documents") from None
        data = asyncio.run(
            generate_dataset(
                docs,
                spec.judge,
                version=version,
                count=count,
                seed=seed,
                budget=spec.budget,
                allow_provider=allow_provider,
            )
        )
        save(output, data)
        typer.echo(f"Created {len(data.cases)} synthetic cases for human review.")


def from_trace(trace: Path, output: Path, version: str = "1") -> None:
    """Import historical queries without using observed answers as reference labels."""
    with boundary("text"):
        save(output, TraceAdapter(trace).dataset(version))
        typer.echo("Created historical development dataset.")


def metrics_list(format: Format = Format.text) -> None:
    """Show metric names, methods, units and definitions."""
    if format == Format.json:
        typer.echo(json.dumps([d.model_dump() for d in METRICS.values()]))
    else:
        t = Table("Metric", "Method", "Unit", "Definition")
        for d in METRICS.values():
            t.add_row(d.name, d.method, d.unit, d.description)
        Console().print(t)


def install_commands(app: typer.Typer) -> None:
    app.command("evaluate")(evaluate)
    app.command(
        "benchmark", help="Evaluate a suite and include latency, cost and reliability metrics."
    )(evaluate)
    datasets = typer.Typer(no_args_is_help=True)
    datasets.command("validate")(validate)
    datasets.command("generate")(generate)
    datasets.command("from-trace")(from_trace)
    app.add_typer(datasets, name="dataset")
    metrics = typer.Typer(no_args_is_help=True)
    metrics.command("list")(metrics_list)
    app.add_typer(metrics, name="metrics")
