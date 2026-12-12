"""Only explicitly named entry points are imported. Extensions execute trusted Python."""

from dataclasses import dataclass, field
from importlib.metadata import entry_points, version
from typing import Any, Protocol

from packaging.specifiers import SpecifierSet

from ragguard.adapters import Rule, Scanner
from ragguard.evaluation import EmbeddingProvider, EvaluationReport, JudgeProvider, RuntimeClient
from ragguard.exceptions import ConfigurationError
from ragguard.governance import Control
from ragguard.models import Model, Status
from ragguard.security.models import Record, SecurityReport

from .contracts import Assessment


class Measurement(Model):
    status: Status
    message: str
    evidence: list[str]


class Metric(Protocol):
    def measure(self, report: EvaluationReport) -> Measurement: ...


class SecurityTest(Protocol):
    def inspect(self, report: SecurityReport) -> list[Record]: ...


class Exporter(Protocol):
    def render(self, report: Assessment) -> str: ...


@dataclass(frozen=True)
class Plugin:
    api: int
    requires: str
    scanner: Scanner | None = None
    rules: tuple[Rule, ...] = ()
    adapter: RuntimeClient | None = None
    judge: JudgeProvider | None = None
    embedding: EmbeddingProvider | None = None
    metrics: dict[str, Metric] = field(default_factory=dict)
    security: tuple[SecurityTest, ...] = ()
    controls: tuple[Control, ...] = ()
    exporters: dict[str, Exporter] = field(default_factory=dict)


def discover(names: list[str], *, enabled: bool = False) -> Plugin:
    if names and not enabled:
        raise ConfigurationError("Configured plugins require explicit trust via --allow-plugins.")
    selected: dict[str, Any] = {}
    metrics: dict[str, Metric] = {}
    exporters: dict[str, Exporter] = {}
    rules: list[Rule] = []
    controls: list[Control] = []
    security: list[SecurityTest] = []
    for name in names:
        matches = list(entry_points(group="ragguard.plugins", name=name))
        if len(matches) != 1:
            raise ConfigurationError("Expected one installed plugin per configured name.")
        try:
            plugin = matches[0].load()()
            if (
                not isinstance(plugin, Plugin)
                or plugin.api != 1
                or not plugin.requires
                or version("RagGovern") not in SpecifierSet(plugin.requires)
            ):
                raise ValueError
            for attr, method in (
                ("scanner", "discover"),
                ("adapter", "execute"),
                ("judge", "complete"),
                ("embedding", "embed"),
            ):
                candidate = getattr(plugin, attr)
                if candidate is not None:
                    if attr in selected or not callable(getattr(candidate, method, None)):
                        raise ValueError
                    selected[attr] = candidate
            if metrics.keys() & plugin.metrics.keys() or exporters.keys() & plugin.exporters.keys():
                raise ValueError
            for group, method in (
                (plugin.rules, "evaluate"),
                (plugin.metrics.values(), "measure"),
                (plugin.security, "inspect"),
                (plugin.exporters.values(), "render"),
            ):
                if not all(callable(getattr(obj, method, None)) for obj in group):
                    raise ValueError
            metrics.update(plugin.metrics)
            exporters.update(plugin.exporters)
            rules.extend(plugin.rules)
            controls.extend(Control.model_validate(c) for c in plugin.controls)
            security.extend(plugin.security)
        except Exception:
            raise ConfigurationError(
                "Plugin failed validation. Check API 1, package version and duplicate extensions."
            ) from None
    return Plugin(
        api=1,
        requires=">=0.6",
        rules=tuple(rules),
        controls=tuple(controls),
        security=tuple(security),
        metrics=metrics,
        exporters=exporters,
        **selected,
    )
