"""Explicit ordered dependencies. No profile grants runtime or plugin permission."""

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from threading import Event
from time import perf_counter as monotonic
from uuid import uuid4

from ragguard.config import load_config
from ragguard.core import RAGGuard
from ragguard.evaluation import EvaluationRunner, load_suite, read_baseline
from ragguard.evaluation.contracts import Budget
from ragguard.evaluation.data import fingerprint
from ragguard.exceptions import ConfigurationError
from ragguard.governance import AssuranceRunner
from ragguard.governance.evidence import clean, file_hash
from ragguard.models import Model, Severity, Status
from ragguard.risk import RiskPolicy, assess
from ragguard.security import SecurityPolicy, assess_security, service_check
from ragguard.security.imports import evaluation
from ragguard.security.io import load
from ragguard.security.models import Record

from .analysis import Analysis
from .contracts import Assessment, Engine, Preset, Results, Tracking, Workflow
from .plugins import Measurement, discover
from .recommend import correlate, roadmap


def selection(w: Workflow) -> list[Engine]:
    order: tuple[Engine, ...] = ("static", "evaluation", "security", "risk", "governance")
    profiles: dict[Preset, tuple[Engine, ...]] = {
        "development": ("static",),
        "pre-production": ("static", "evaluation", "security"),
        "production-readiness": order,
        "security-assessment": ("security", "risk"),
        "governance-review": ("governance",),
        "comprehensive-assurance": order,
    }
    selected = set(w.engines or profiles[w.profile])
    if "risk" in selected:
        selected.add("security")
    if w.required_controls:
        selected.add("governance")
    return [e for e in order if e in selected]


def bounded(b: Budget, w: Workflow, remaining: float) -> Budget:
    if remaining <= 0:
        raise TimeoutError
    return b.model_copy(
        update={
            "time_budget_s": min(remaining, b.time_budget_s),
            "concurrency": min(w.concurrency, b.concurrency),
        }
    )


class AssessmentOrchestrator:
    def __init__(self, workflow: Workflow | Path | str | None = None) -> None:
        self.base = Path.cwd()
        if isinstance(workflow, (Path, str)):
            path = Path(workflow).resolve()
            self.base = path.parent
            self.workflow = load(path, Workflow)
        else:
            self.workflow = workflow or Workflow()

    def run(
        self,
        project: Path | str = ".",
        *,
        allow_runtime: bool = False,
        allow_provider: bool = False,
        active: bool = False,
        allow_plugins: bool = False,
        cancel: Event | None = None,
        progress: Callable[[str], None] | None = None,
        previous: Assessment | None = None,
    ) -> Assessment:
        started = monotonic()
        timestamp = datetime.now(UTC)
        w = self.workflow
        engines = selection(w)
        if active and ("security" not in engines or not w.security or not progress):
            raise ConfigurationError(
                "Active checks require security selection, a policy and a scope announcement callback."
            )
        root = Path(project).resolve()
        if not root.is_dir():
            raise ConfigurationError("Select a project directory.")
        scope = fingerprint(["project", w.project_id]) if w.project_id else fingerprint(str(root))
        if previous and previous.scope != scope:
            raise ConfigurationError("Previous assessment targets another project.")
        ext = discover(w.plugins, enabled=allow_plugins)
        settings = load_config(
            self.base / w.scan_config if w.scan_config else None, environment={}, project=root
        ).model_copy(update={"output": None})
        if w.fail_static is None:
            w = w.model_copy(update={"fail_static": settings.severity_threshold})
        sec = (
            load(self.base / w.security, SecurityPolicy)
            if w.security and "security" in engines
            else SecurityPolicy()
        )
        if sec.retention == "summary":
            raise ConfigurationError(
                "Unified export requires structural evidence. Use security alone for summary-only retention."
            )
        tracker = load(self.base / w.tracking, Tracking) if w.tracking else None
        if tracker and tracker.scope != scope:
            raise ConfigurationError("Tracking scope differs from the assessment.")
        states: dict[str, Status] = {}
        notes: dict[str, str] = {}
        results = Results()
        analysis = Analysis(w)
        deadline = started + w.time_budget_s
        announce = progress or (lambda _: None)
        current: dict[str, Model | None] = {}
        hashes = {}
        for name, path in (
            ("security", w.security),
            ("risk", w.risk),
            ("suite", w.suite),
            ("scan_config", w.scan_config),
        ):
            if path and (self.base / path).is_file():
                hashes[name] = file_hash(self.base / path)
        for engine in engines:
            key = "register" if engine == "risk" else engine
            if engine != "governance":
                current[key] = None
            try:
                announce("Assessing " + engine)
                if (cancel and cancel.is_set()) or monotonic() >= deadline:
                    states[engine] = Status.skipped
                    notes[engine] = "Cancelled or out of time."
                    continue
                if engine == "static":
                    scan = RAGGuard(settings, scanner=ext.scanner, rules=ext.rules).scan()
                    results = results.model_copy(update={"static": scan})
                    if scan.summary.counts.get(Status.error):
                        states[engine] = Status.error
                elif engine == "evaluation":
                    if not w.suite:
                        states[engine] = Status.not_assessed
                        notes[engine] = "Provide an evaluation suite."
                        continue
                    path = self.base / w.suite
                    suite = load_suite(path)
                    suite = suite.model_copy(
                        update={"budget": bounded(suite.budget, w, deadline - monotonic())}
                    )
                    runner = EvaluationRunner(
                        suite,
                        base=path.parent,
                        adapter=ext.adapter,
                        judge=ext.judge,
                        embedding=ext.embedding,
                    )
                    ev = runner.run(
                        allow_runtime=allow_runtime,
                        allow_provider=allow_provider,
                        offline=not (allow_runtime or allow_provider),
                        baseline=read_baseline(self.base / w.baseline) if w.baseline else None,
                    )
                    results = results.model_copy(update={"evaluation": ev})
                    for label, metric in ext.metrics.items():
                        measurement = Measurement.model_validate(metric.measure(ev))
                        analysis.checks["evaluation." + label] = measurement.status
                        if measurement.status == Status.failed:
                            analysis.failed.append(label)
                            analysis.add(
                                "evaluation",
                                label,
                                "plugin",
                                clean(measurement.message),
                                Severity.high,
                                "Extension criterion failed.",
                                "Review metric evidence and repeat.",
                                [clean(x) for x in measurement.evidence],
                                True,
                            )
                        elif measurement.status != Status.passed:
                            analysis.missing.append(label)
                elif engine == "security":
                    policy = (
                        sec.model_copy(update={"evaluation": None})
                        if "evaluation" in engines
                        else sec
                    )
                    security = assess_security(
                        settings,
                        policy,
                        base=(self.base / w.security).parent if w.security else self.base,
                    )
                    records = list(security.records)
                    if results.evaluation:
                        records.extend(evaluation(results.evaluation))
                    for test in ext.security:
                        records.extend(Record.model_validate(rec) for rec in test.inspect(security))
                    security = security.model_copy(
                        update={
                            "records": records,
                            "coverage": fingerprint(
                                [
                                    security.coverage,
                                    w.plugins,
                                    sec.active.model_dump(mode="json") if active else False,
                                    results.evaluation.dataset_hash if results.evaluation else None,
                                ]
                            ),
                        }
                    )
                    results = results.model_copy(update={"security": security})
                    if active:
                        active_policy = sec.active.model_copy(
                            update={"budget": bounded(sec.active.budget, w, deadline - monotonic())}
                        )
                        live = asyncio.run(
                            service_check(active_policy, authorized=True, announce=announce)
                        )
                        security = security.model_copy(update={"records": [*records, *live]})
                        results = results.model_copy(update={"security": security})
                elif engine == "risk":
                    if not results.security or states.get("security") != Status.passed:
                        states[engine] = Status.skipped
                        notes[engine] = "Security results unavailable."
                        continue
                    register = assess(
                        results.security,
                        load(self.base / w.risk, RiskPolicy) if w.risk else RiskPolicy(),
                    )
                    results = results.model_copy(update={"risk": register})
                else:
                    if not w.governance:
                        states[engine] = Status.not_assessed
                        notes[engine] = "Provide a governance policy."
                        continue
                    assurance = AssuranceRunner(
                        self.base / w.governance, w.governance_profile, extensions=ext.controls
                    )
                    report = assurance.run(
                        reports=current, previous=previous.results.governance if previous else None
                    )
                    results = results.model_copy(update={"governance": report})
                states.setdefault(engine, Status.passed)
                if engine != "governance":
                    current[key] = getattr(results, engine)
            except KeyboardInterrupt:
                cancel = Event()
                cancel.set()
                states[engine] = Status.skipped
                notes[engine] = "Interrupted."
            except TimeoutError:
                states[engine] = Status.skipped
                notes[engine] = "Budget exhausted."
            except ConfigurationError as exc:
                states[engine] = Status.not_assessed
                notes[engine] = clean(str(exc))
            except Exception:
                states[engine] = Status.error
                notes[engine] = "Engine failed. Run its individual command to diagnose."
        if monotonic() > deadline:
            analysis.missing.append("time_budget")
        analysis.collect(results, states, sec.severity_threshold, sec.fail_on_unknown)
        if w.profile == "production-readiness":
            if not results.evaluation or not results.evaluation.thresholds:
                analysis.missing.append("evaluation.thresholds")
            if results.risk and any(r.assessment.provisional for r in results.risk.risks):
                analysis.missing.append("risk.provisional")
        items = list(analysis.items.values())
        ready = analysis.scores()
        plan = roadmap(scope, items, w, tracker)
        return Assessment(
            run_id=uuid4().hex,
            package_version=version("RagGovern"),
            timestamp=timestamp,
            duration_s=round(monotonic() - started, 6),
            scope=scope,
            profile=w.profile,
            engines=states,
            diagnostics=notes,
            results=results,
            issues=items,
            correlations=correlate(items, w),
            readiness=ready,
            plan=plan,
            checks=analysis.checks,
            policy_hash=fingerprint(
                [
                    w.model_dump(mode="json", exclude={"tracking"}),
                    hashes,
                    active,
                    results.governance.snapshot.get("policies") if results.governance else None,
                ]
            ),
            limitations=[
                "Only selected engines and configured gates are assessed. No certification or safety guarantee.",
                "Correlations and proposed causes require investigation. Human review is required before any change.",
                "Deadlines and cancellation are cooperative between stages. Isolate untrusted workloads.",
            ],
        )
