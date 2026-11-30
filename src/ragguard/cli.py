"""Presentation layer only. Exit codes: 0 complete, 1 threshold, 2 input, 3 internal."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from . import RAGGuard, __version__
from .exceptions import ConfigurationError
from .models import Severity, Status

app = typer.Typer(no_args_is_help=True, pretty_exceptions_enable=False)
config_app = typer.Typer(no_args_is_help=True)
app.add_typer(config_app, name="config")
PathArg = Annotated[Path | None, typer.Argument(help="Local project directory")]
ConfigOption = Annotated[
    Path | None, typer.Option("--config", "-c", help="Operator configuration file")
]
ProfileOption = Annotated[str | None, typer.Option("--profile")]
ArchitectureOption = Annotated[
    Path | None, typer.Option("--architecture", help="Project-relative portable pipeline JSON file")
]


class Format(StrEnum):
    text = "text"
    json = "json"


class InspectFormat(StrEnum):
    text = "text"
    json = "json"
    mermaid = "mermaid"


def table(title: str, columns: tuple[str, ...], rows: list[tuple[str, ...]]) -> None:
    t = Table(title=title)
    for col in columns:
        t.add_column(col)
    from rich.text import Text

    for row in rows:
        t.add_row(*(Text(s) for s in row))
    Console().print(t)


@contextmanager
def boundary(fmt: str) -> Iterator[None]:
    try:
        yield
    except typer.Exit:
        raise
    except Exception as exc:
        message = str(exc) if isinstance(exc, ConfigurationError) else "Internal assessment error."
        typer.echo(json.dumps({"error": message}) if fmt == "json" else message, err=True)
        raise typer.Exit(2 if isinstance(exc, ConfigurationError) else 3) from None


def service(
    config: Path | None,
    profile: str | None,
    project: Path | None = None,
    severity: Severity | None = None,
    output: Path | None = None,
    architecture: Path | None = None,
) -> RAGGuard:
    if config is None and Path("ragguard.yaml").is_file():
        config = Path("ragguard.yaml")
    return RAGGuard.from_config(
        config,
        profile=profile,
        project=project,
        severity_threshold=severity,
        output=output,
        architecture_file=architecture,
    )


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context, version: Annotated[bool, typer.Option("--version", is_eager=True)] = False
) -> None:
    """Discover and assess the static architecture of a local RAG project."""
    if version:
        typer.echo(__version__)
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())


@app.command()
def init(
    path: Annotated[Path, typer.Argument()] = Path("ragguard.yaml"), format: Format = Format.text
) -> None:
    """Create a starter policy."""
    with boundary(format):
        RAGGuard.init(path)
        typer.echo(
            json.dumps({"created": str(path)}) if format == Format.json else f"Created {path}"
        )


@config_app.command()
def validate(
    path: Annotated[Path, typer.Argument()] = Path("ragguard.yaml"),
    profile: ProfileOption = None,
    format: Format = Format.text,
) -> None:
    """Validate the selected assessment configuration."""
    with boundary(format):
        RAGGuard.validate_config(path, profile=profile)
        typer.echo('{"valid":true}' if format == Format.json else "Configuration is valid.")


@app.command()
def rules(format: Format = Format.text) -> None:
    """List supported rules and their evaluation criteria."""
    infos = RAGGuard.from_config(environment={}).rules()
    if format == Format.json:
        typer.echo(json.dumps([info.model_dump(mode="json") for info in infos], indent=2))
    else:
        table(
            "Rule catalog",
            ("ID", "Severity", "Title", "Description"),
            [(r.id, r.severity, r.title, r.description) for r in infos],
        )


@app.command()
def scan(
    project: PathArg = None,
    config: ConfigOption = None,
    profile: ProfileOption = None,
    severity_threshold: Severity | None = None,
    output: Path | None = None,
    architecture: ArchitectureOption = None,
    format: Format = Format.text,
) -> None:
    """Assess source and configuration using the selected policy."""
    with boundary(format):
        run = service(config, profile, project, severity_threshold, output, architecture).scan()
        if format == Format.json:
            typer.echo(run.model_dump_json(indent=2))
        else:
            typer.echo(f"Retrieval-to-generation wiring: {run.architecture.grounding.status}")
            table(
                "Static findings",
                ("Rule", "Severity", "Location", "Finding"),
                [
                    (
                        f.rule_id,
                        f.severity,
                        f"{f.evidence.file}:{f.evidence.line or '-'}",
                        f.explanation,
                    )
                    for r in run.results
                    for f in r.findings
                ],
            )
            typer.echo("  ".join(f"{s.value}={n}" for s, n in run.summary.counts.items() if n))
            for d in run.inventory.diagnostics:
                typer.echo(f"{d.file}  {d.signal}")
            typer.echo(
                f"{run.summary.finding_count} findings. Incomplete coverage: {run.summary.incomplete}."
            )
        if run.summary.counts[Status.error]:
            raise typer.Exit(3)
        if run.summary.threshold_violated:
            raise typer.Exit(1)


@app.command()
def inspect(
    project: PathArg = None,
    config: ConfigOption = None,
    profile: ProfileOption = None,
    architecture: ArchitectureOption = None,
    format: InspectFormat = InspectFormat.text,
) -> None:
    """Display component inventory and static relationships."""
    with boundary(format):
        snapshot = service(config, profile, project, architecture=architecture).inspect()
        if format == InspectFormat.json:
            typer.echo(snapshot.model_dump_json(indent=2))
        elif format == InspectFormat.mermaid:
            typer.echo(snapshot.architecture.mermaid())
        else:
            grounding = snapshot.architecture.grounding
            typer.echo(f"Retrieval-to-generation wiring: {grounding.status}")
            if grounding.example_path:
                nodes = {c.id: c for c in snapshot.architecture.components}
                typer.echo(" -> ".join(nodes[key].name for key in grounding.example_path))
            table(
                "Static architecture",
                ("Kind", "Name", "Evidence", "Location"),
                [
                    (c.kind, c.name, c.detection, f"{c.evidence.file}:{c.evidence.line or '-'}")
                    for c in snapshot.architecture.components
                ],
            )
            typer.echo(
                "Technologies: "
                + ", ".join(sorted({t.name for t in snapshot.inventory.technologies}))
            )
            for d in snapshot.inventory.diagnostics:
                typer.echo(f"{d.file}  {d.signal}")
            typer.echo(snapshot.architecture.limitation)
