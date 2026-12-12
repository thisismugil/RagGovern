import os
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .assessment import Assessment, Difference, Plan, Workflow
    from .evaluation import EvaluationReport
    from .governance import Report
    from .governance.policy import Profile
    from .security import SecurityPolicy, SecurityReport

from .adapters import AssessmentEngine, ReportExporter, Rule, Scanner
from .config import RuleOverride, Settings, initialize, load_config
from .discovery import StaticScanner
from .exceptions import ConfigurationError
from .logging import assessment_logger, log_event
from .models import AssessmentRun, AssessmentSummary, RuleInfo, RuleResult, Snapshot, Status
from .rules import RuleRegistry, builtin_rules


class StaticAssessment:
    def __init__(self, registry: RuleRegistry) -> None:
        self.registry = registry

    def assess(self, snapshot: Snapshot, settings: Settings) -> AssessmentRun:
        self.registry.validate(settings)
        results = []
        for rule in self.registry.rules:
            id = rule.info.id
            if (
                id in settings.disabled_rules
                or settings.enabled_rules is not None
                and id not in settings.enabled_rules
            ):
                results.append(RuleResult(rule_id=id, status=Status.skipped))
                continue
            try:
                result = rule.evaluate(snapshot, settings.overrides.get(id, RuleOverride()))
            except Exception:
                # A trusted plugin may fail. Never serialize its arbitrary exception text.
                result = RuleResult(rule_id=id, status=Status.error)
            results.append(result)
        counts = Counter(r.status for r in results)
        findings = {f.fingerprint: f for r in results for f in r.findings}
        summary = AssessmentSummary(
            counts={s: counts[s] for s in Status},
            finding_count=len(findings),
            threshold_violated=any(
                f.severity.reaches(settings.severity_threshold) for f in findings.values()
            ),
            incomplete=bool(
                snapshot.inventory.diagnostics
                or any(c.kind == "unknown" for c in snapshot.architecture.components)
                or counts[Status.not_assessed]
                or counts[Status.error]
                or any(r.unresolved for r in results)
            ),
        )
        return AssessmentRun(
            inventory=snapshot.inventory,
            architecture=snapshot.architecture,
            results=results,
            summary=summary,
        )


class JSONExporter:
    def render(self, run: AssessmentRun) -> str:
        return run.model_dump_json(indent=2)


class RAGGuard:
    """Shared assessment facade. All plugins are supplied explicitly by the caller."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        scanner: Scanner | None = None,
        rules: Iterable[Rule] = (),
        engine: AssessmentEngine | None = None,
        exporter: ReportExporter | None = None,
    ) -> None:
        self.settings = settings if settings is not None else load_config()
        self.registry = RuleRegistry((*builtin_rules(), *rules))
        self.registry.validate(self.settings)
        self.scanner = scanner or StaticScanner()
        self.engine = engine or StaticAssessment(self.registry)
        self.exporter = exporter or JSONExporter()

    @classmethod
    def from_config(
        cls,
        path: Path | None = None,
        *,
        profile: str | None = None,
        environment: Mapping[str, str] | None = None,
        **options: Any,
    ) -> "RAGGuard":
        return cls(load_config(path, profile=profile, environment=environment, **options))

    @staticmethod
    def validate_config(path: Path, *, profile: str | None = None) -> Settings:
        """Validate and return the effective built-in policy for a selected profile."""
        return RAGGuard.from_config(path, profile=profile).settings

    @staticmethod
    def init(path: Path = Path("ragguard.yaml")) -> None:
        initialize(path)

    @staticmethod
    def evaluate(suite: Path | str, **options: Any) -> "EvaluationReport":
        """Run a versioned evaluation suite. Live execution requires explicit authorization."""
        from .evaluation import EvaluationRunner

        return EvaluationRunner.from_file(Path(suite)).run(**options)

    def security(
        self, policy: "SecurityPolicy | None" = None, *, base: Path = Path(".")
    ) -> "SecurityReport":
        """Assess local evidence without making runtime requests."""
        from .security import SecurityPolicy, assess_security

        return assess_security(self.settings, policy or SecurityPolicy(), base=base)

    @staticmethod
    def govern(policy: Path | str, profile: "Profile" = "production", **options: Any) -> "Report":
        """Assess local Stage 1–3 reports and governance records."""
        from .governance import AssuranceRunner

        return AssuranceRunner(policy, profile).run(**options)

    @staticmethod
    def assess(
        project: Path | str = ".", workflow: "Workflow|Path|str|None" = None, **options: Any
    ) -> "Assessment":
        from .assessment import AssessmentOrchestrator

        return AssessmentOrchestrator(workflow).run(project, **options)

    @staticmethod
    def recommend(run: "Assessment") -> "Plan":
        return run.plan

    @staticmethod
    def report(
        run: "Assessment", fmt: str = "text", *, executive: bool = False, output: Path | None = None
    ) -> str:
        from .assessment import render
        from .security.io import write_new

        text = render(run, fmt, executive=executive)
        if output:
            write_new(output, text)
        return text

    @staticmethod
    def compare(before: "Assessment", after: "Assessment", tolerance: float = 0) -> "Difference":
        from .assessment import compare

        return compare(before, after, tolerance)

    def rules(self) -> tuple[RuleInfo, ...]:
        return tuple(r.info for r in self.registry.rules)

    def inspect(self, project: Path | str | None = None) -> Snapshot:
        settings = (
            self.settings
            if project is None
            else self.settings.model_copy(update={"project": Path(project)})
        )
        return self.scanner.discover(settings)

    def scan(self, project: Path | str | None = None) -> AssessmentRun:
        snapshot = self.inspect(project)
        run = self.engine.assess(snapshot, self.settings)
        if self.settings.output is not None:
            payload = self.exporter.render(run) + "\n"
            path = self.settings.output
            try:
                with path.open("x", encoding="utf-8") as stream:
                    try:
                        stream.write(payload)
                    except OSError:
                        stream.close()
                        os.unlink(path)
                        raise
            except OSError:
                raise ConfigurationError(
                    "Cannot create report. Choose a new writable output file."
                ) from None
        log_event(
            assessment_logger(self.settings.logging),
            f"Assessed {len(run.inventory.files)} files, {run.summary.finding_count} findings",
        )
        return run
