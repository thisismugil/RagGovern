"""Trusted, explicitly injected extension interfaces. No automatic plugin loading."""

from typing import Protocol

from .config import RuleOverride, Settings
from .models import AssessmentRun, RuleInfo, RuleResult, Snapshot


class Scanner(Protocol):
    def discover(self, settings: Settings) -> Snapshot: ...


class Rule(Protocol):
    @property
    def info(self) -> RuleInfo: ...
    def evaluate(self, snapshot: Snapshot, override: RuleOverride) -> RuleResult: ...


class RuntimeAdapter(Protocol):
    def snapshot(self) -> Snapshot:
        """Return evidence collected with the application owner's consent."""
        ...


class AssessmentEngine(Protocol):
    def assess(self, snapshot: Snapshot, settings: Settings) -> AssessmentRun: ...


class ReportExporter(Protocol):
    def render(self, run: AssessmentRun) -> str: ...
