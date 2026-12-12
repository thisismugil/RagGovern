"""Offline policy, evidence and assurance commands."""

import json
from datetime import date
from pathlib import Path
from typing import Annotated, Any, cast

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from ragguard.cli_common import Format, boundary
from ragguard.exceptions import ConfigurationError
from ragguard.models import Status
from ragguard.security.io import load, write_new

from .assurance import AssuranceRunner, Report
from .evidence import Manifest, authorized, sanitize
from .policy import Profile, catalog, read_policy


def day(value: str | None) -> date | None:
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        raise ConfigurationError("Use YYYY-MM-DD dates.") from None


def render(data: Any, fmt: Format, output: Path | None) -> None:
    text = json.dumps(data, indent=2, ensure_ascii=True, allow_nan=False)
    if output:
        write_new(output, text)
    if fmt == Format.json:
        typer.echo(text)
    elif isinstance(data, dict) and "deployment" in data:
        console = Console()
        grid = Table(
            "Control",
            "Objective",
            "Design",
            "Operation",
            "Policy",
            "Exception",
            title="Governance and assurance",
        )
        for r in data["controls"]:
            grid.add_row(
                *[
                    Text(v)
                    for v in [
                        r["control"],
                        r["objective"],
                        r["design"],
                        r["operation"],
                        r["policy"],
                        "waived" if r["waived"] else "",
                    ]
                ]
            )
        console.print(grid)
        typer.echo("Deployment gate  " + data["deployment"])
        if data["blockers"]:
            typer.echo("Blocked by  " + ", ".join(data["blockers"]))
        for r in data["controls"]:
            if r["policy"] not in ("passed", "not_applicable"):
                typer.echo(r["control"] + "  " + " ".join(r["limitations"] + [r["remediation"]]))
        for key, ids in data["changes"].items():
            typer.echo("Reassess after " + key + " change  " + ", ".join(ids))
        typer.echo("Local assessment only. Human review required.")
    elif isinstance(data, list):
        for row in data:
            typer.echo(f"{row['id']}  {row['domain']}  {row['objective']} ({row['automation']})")
    else:
        typer.echo(text)


def assess(
    ctx: typer.Context,
    policy: Path,
    profile: str = "production",
    control: Annotated[list[str] | None, typer.Option()] = None,
    domain: Annotated[list[str] | None, typer.Option()] = None,
    start: str | None = None,
    end: str | None = None,
    previous: Path | None = None,
    output: Path | None = None,
    evidence_output: Path | None = None,
    format: Format = Format.text,
) -> None:
    """Assess a trusted local governance policy and its referenced evidence."""
    with boundary(format):
        runner = AssuranceRunner(policy, cast(Profile, profile))
        report = runner.run(
            start=day(start),
            end=day(end),
            controls=control,
            domains=domain,
            previous=load(previous, Report) if previous else None,
        )
        if evidence_output:
            write_new(evidence_output, report.manifest.model_dump_json(indent=2))
        view = ctx.info_name
        data = report.model_dump(mode="json")
        if view in ("inventory", "maturity"):
            data = data[view]
        render(data, format, output)
        if view != "inventory" and report.deployment in (Status.failed, Status.error):
            raise typer.Exit(1)


def list_controls(
    policy: Path | None = None, domain: str | None = None, format: Format = Format.text
) -> None:
    """Show original and optionally imported controls."""
    with boundary(format):
        controls = read_policy(policy)[1] if policy else catalog().controls
        render(
            [
                sanitize(c.model_dump(mode="json"))
                for c in controls
                if not domain or c.domain == domain
            ],
            format,
            None,
        )


def validate(path: Path, format: Format = Format.text) -> None:
    """Validate the policy and referenced catalogs without assessing artifacts."""
    with boundary(format):
        p, controls = read_policy(path)
        render(
            {"valid": True, "profiles": list(p.profiles), "control_count": len(controls)},
            format,
            None,
        )


def verify(path: Path, policy: Path | None = None, format: Format = Format.text) -> None:
    """Check a manifest, optionally rehashing files authorized by a trusted policy."""
    with boundary(format):
        manifest = load(path, Manifest)
        valid = manifest.verify(authorized(read_policy(policy)[0], policy) if policy else None)
        render(
            {
                "valid": valid,
                "mode": "manifest_and_files" if policy else "manifest_only",
                "records": len(manifest.records),
            },
            format,
            None,
        )
        if not valid:
            raise typer.Exit(1)


def install(app: typer.Typer) -> None:
    for name in ("govern", "audit", "inventory", "maturity"):
        app.command(name)(assess)
    controls = typer.Typer(no_args_is_help=True)
    controls.command("list")(list_controls)
    controls.command("test")(assess)
    app.add_typer(controls, name="controls")
    for group, name, command in (("policy", "validate", validate), ("evidence", "verify", verify)):
        sub = typer.Typer(no_args_is_help=True)
        sub.command(name)(command)
        app.add_typer(sub, name=group)
