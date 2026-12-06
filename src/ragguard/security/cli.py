"""Local security review and risk register commands."""

import asyncio
import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, get_args

import typer

from ragguard.cli_common import boundary
from ragguard.config import load_config
from ragguard.evaluation.data import fingerprint
from ragguard.exceptions import ConfigurationError
from ragguard.models import Severity
from ragguard.risk import RiskPolicy, RiskRegister, assess, compare

from .engine import assess_security
from .io import load, serialize, write_new
from .models import Scenario, SecurityPolicy, SecurityReport
from .runtime import scope, service_check


class Format(StrEnum):
    text = "text"
    json = "json"
    csv = "csv"


def present(data: dict[str, Any], fmt: Format, items: str, output: Path | None) -> None:
    if fmt == Format.text:
        rows = data.get(items, [])
        lines = []
        for r in rows:
            if "rule" in r:
                lines.append(
                    f"{r['status']:13} {r['source']} {r['rule']} {r['component']}  {r['observation']}"
                )
            elif "treatment" in r:
                lines.append(
                    f"{r['id']}  {r['component']}  {r['status']}  {r['treatment']['priority'] or 'unrated'}  {r['treatment']['action']}"
                )
            else:
                lines.append(json.dumps(r, ensure_ascii=True))
        summary = {k: v for k, v in data.items() if k not in {items, "matrix", "closures"}}
        text = json.dumps(summary, ensure_ascii=True) + "\n" + "\n".join(lines)
    else:
        text = serialize(data, fmt, items)
    if output:
        write_new(output, text)
    else:
        typer.echo(text)


def security(
    project: Annotated[Path | None, typer.Argument()] = None,
    policy: Path | None = None,
    config: Path | None = None,
    active: bool = False,
    rules: bool = False,
    dry_run: bool = False,
    category: Annotated[list[str] | None, typer.Option("--category")] = None,
    min_severity: Severity | None = None,
    format: Format = Format.text,
    output: Path | None = None,
) -> None:
    """Review static, privacy and recorded security evidence. Active mode adds a fixed service query."""
    with boundary(format):
        p = load(policy, SecurityPolicy) if policy else SecurityPolicy()
        if rules:
            from .privacy import Privacy
            from .static import Collector

            present(
                {"rules": [r.info.model_dump(mode="json") for r in Collector(Privacy()).rules()]},
                format,
                "rules",
                output,
            )
            return
        selected = set(category or ())
        if selected - set(get_args(Scenario)):
            raise ConfigurationError("Unknown synthetic scenario category.")
        if active and policy is None:
            raise ConfigurationError("Active checking requires an explicit policy file.")
        endpoint = scope(p.active) if active else None
        if dry_run:
            present(
                {
                    "dry_run": True,
                    "endpoint": endpoint,
                    "active": active,
                    "scheduled": p.active.requests if active else 0,
                    "budget": p.active.budget.model_dump(),
                    "scenario_categories": sorted(selected),
                },
                format,
                "records",
                output,
            )
            return
        if config is None and Path("ragguard.yaml").is_file():
            config = Path("ragguard.yaml")
        report = assess_security(
            load_config(config, project=project),
            p,
            base=policy.parent if policy else Path("."),
            categories=selected,
        )
        if active:
            extra = asyncio.run(
                service_check(p.active, authorized=True, announce=lambda s: typer.echo(s, err=True))
            )
            report = report.model_copy(
                update={
                    "records": [*report.records, *extra],
                    "coverage": fingerprint([report.coverage, p.active.model_dump()]),
                }
            )
        data = report.model_dump(mode="json")
        if p.retention == "summary":
            data = {
                "version": 1,
                "scope": report.scope,
                "counts": report.counts(),
                "diagnostic_count": len(report.diagnostics),
                "retention": "summary",
            }
        elif min_severity:
            data["records"] = [
                r.model_dump(mode="json")
                for r in report.records
                if r.severity.reaches(min_severity)
            ]
            data["coverage"] = fingerprint([report.coverage, min_severity.value])
        present(data, format, "records", output)
        raise typer.Exit(report.exit_code(p))


def risk_assess(
    report: Path,
    policy: Path | None = None,
    format: Format = Format.text,
    output: Path | None = None,
) -> None:
    """Generate a risk register from a structural security JSON report."""
    with boundary(format):
        result = assess(
            load(report, SecurityReport), load(policy, RiskPolicy) if policy else RiskPolicy()
        )
        present(result.model_dump(mode="json"), format, "risks", output)
        raise typer.Exit(int(bool(result.policy_violations)))


def register(register: Path, format: Format = Format.text, output: Path | None = None) -> None:
    """Display or export an existing risk register."""
    with boundary(format):
        present(load(register, RiskRegister).model_dump(mode="json"), format, "risks", output)


def risk_compare(
    previous: Path, current: Path, format: Format = Format.text, output: Path | None = None
) -> None:
    """Compare risk evidence, verified closure decisions and unresolved priorities."""
    with boundary(format):
        result = compare(load(previous, RiskRegister), load(current, RiskRegister))
        present(result.model_dump(mode="json"), format, "items", output)
        raise typer.Exit(int(not result.comparable))


def install(app: typer.Typer) -> None:
    app.command("security")(security)
    sub = typer.Typer(no_args_is_help=True)
    sub.command("assess")(risk_assess)
    sub.command("register")(register)
    sub.command("compare")(risk_compare)
    app.add_typer(sub, name="risk")
