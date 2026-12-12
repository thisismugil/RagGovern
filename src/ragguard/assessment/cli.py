"""Unified CLI. Progress goes to stderr. Exports never overwrite existing files."""

import asyncio
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

from ragguard.cli_common import boundary
from ragguard.evaluation import load_suite
from ragguard.evaluation.data import read_text
from ragguard.evaluation.providers import provider
from ragguard.exceptions import ConfigurationError
from ragguard.security.io import load, write_new

from .contracts import Assessment, Workflow
from .orchestrator import AssessmentOrchestrator, selection
from .plugins import discover
from .recommend import compare, explain
from .reports import render


def emit(text: str, output: Path | None) -> None:
    if output:
        write_new(output, text)
    else:
        encoding = sys.stdout.encoding or "utf-8"
        typer.echo(text.encode(encoding, errors="backslashreplace").decode(encoding))


def assess(
    project: Annotated[Path, typer.Argument()] = Path("."),
    workflow: Path | None = None,
    profile: str | None = None,
    engine: Annotated[list[str] | None, typer.Option()] = None,
    suite: Path | None = None,
    governance: Path | None = None,
    previous: Path | None = None,
    allow_runtime: bool = False,
    allow_provider: bool = False,
    active: bool = False,
    allow_plugins: bool = False,
    format: str = "text",
    output: Path | None = None,
    executive: bool = False,
    quiet: bool = False,
) -> None:
    """Run selected engines. Only explicit switches grant live permissions."""
    with boundary(format):
        runner = AssessmentOrchestrator(workflow)
        data: dict[str, Any] = runner.workflow.model_dump()
        if profile:
            data.update(profile=profile, engines=None)
        if engine:
            data["engines"] = engine
        if suite:
            data["suite"] = suite.resolve()
        if governance:
            data["governance"] = governance.resolve()
        try:
            runner.workflow = Workflow.model_validate(data)
            if not engine and (suite or governance):
                selected = selection(runner.workflow)
                if suite and "evaluation" not in selected:
                    selected.append("evaluation")
                if governance and "governance" not in selected:
                    selected.append("governance")
                runner.workflow = runner.workflow.model_copy(update={"engines": selected})
        except ValueError:
            raise ConfigurationError("Invalid workflow profile or engine selection.") from None

        def announce(message: str) -> None:
            if not quiet or active:
                typer.echo(message, err=True)

        run = runner.run(
            project,
            allow_runtime=allow_runtime,
            allow_provider=allow_provider,
            active=active,
            allow_plugins=allow_plugins,
            progress=announce,
            previous=load(previous, Assessment) if previous else None,
        )
        emit(render(run, format, executive=executive), output)
        if run.exit_code():
            raise typer.Exit(run.exit_code())


def report(
    path: Path,
    format: str = "html",
    output: Path | None = None,
    executive: bool = False,
    plugin: str | None = None,
    allow_plugins: bool = False,
) -> None:
    """Render saved assessment JSON without rerunning engines."""
    with boundary(format):
        run = load(path, Assessment)
        if plugin:
            exporter = discover([plugin], enabled=allow_plugins).exporters.get(format)
            if not exporter:
                raise ConfigurationError("No such plugin format.")
            emit(exporter.render(run), output)
        else:
            emit(render(run, format, executive=executive), output)


def recommend(
    path: Path,
    output: Path | None = None,
    tracker: Path | None = None,
    action: str | None = None,
    adviser_suite: Path | None = None,
    allow_provider: bool = False,
    excerpt: Path | None = None,
    allow_source: bool = False,
) -> None:
    """Export a plan, optionally requesting advice for one action and reviewed fragment."""
    with boundary("json"):
        plan = load(path, Assessment).plan
        if adviser_suite or excerpt or action:
            if (
                not adviser_suite
                or not action
                or not allow_provider
                or excerpt
                and not allow_source
            ):
                raise ConfigurationError(
                    "Choose an action, adviser suite and explicit permissions."
                )
            spec = load_suite(adviser_suite).judge
            if not spec:
                raise ConfigurationError("Configure a judge for advisory requests.")
            target = next((x for x in plan.actions if x.id == action), None)
            if not target:
                raise ConfigurationError("Unknown action ID.")
            suggestion = asyncio.run(
                explain(
                    target,
                    provider(spec),
                    allow_provider=allow_provider,
                    allow_source=allow_source,
                    excerpt=read_text(excerpt) if excerpt else None,
                    timeout=spec.timeout_s,
                )
            )
            plan = plan.model_copy(
                update={"actions": [suggestion if x.id == action else x for x in plan.actions]}
            )
        if tracker:
            write_new(tracker, plan.tracker().model_dump_json(indent=2))
        emit(plan.model_dump_json(indent=2), output)


def compare_runs(
    before: Path, after: Path, tolerance: float = 0, output: Path | None = None
) -> None:
    """Compare compatible runs with a tolerance in percentage points."""
    with boundary("json"):
        diff = compare(load(before, Assessment), load(after, Assessment), tolerance)
        emit(diff.model_dump_json(indent=2), output)
        if diff.regressions or not diff.compatible:
            raise typer.Exit(1)


def install(app: typer.Typer) -> None:
    for name, command in (
        ("assess", assess),
        ("recommend", recommend),
        ("report", report),
        ("compare", compare_runs),
    ):
        app.command(name)(command)
