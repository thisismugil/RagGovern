"""Join local Stage 1–3 observations without invoking scanners or model providers."""

import re
from collections import defaultdict
from datetime import date
from typing import Any, cast

from ragguard.evaluation import EvaluationReport
from ragguard.evaluation.data import fingerprint, read_text
from ragguard.evaluation.metrics import METRICS
from ragguard.evaluation.report import meets
from ragguard.exceptions import ConfigurationError
from ragguard.models import AssessmentRun, Model, Severity, Status
from ragguard.risk import RiskRegister
from ragguard.security.io import load
from ragguard.security.models import SecurityReport

from .evidence import Store, clean, sanitize
from .policy import Condition, ModelEntry, Policy, Role, Settings, combine, evaluate


class Card(Model):
    fields: dict[str, Any]
    provenance: dict[str, str]


class Inventory(Model):
    system: Card
    models: list[Card]


def card(obj: Model, source: str) -> Card:
    data = obj.model_dump(mode="json")
    return Card(
        fields=sanitize(data),
        provenance={k: source if v not in (None, [], "") else "unknown" for k, v in data.items()},
    )


class Observations:
    def __init__(self, p: Policy, s: Settings, store: Store, end: date) -> None:
        self.excluded: list[str] = []

        def retain(key: str, observed: date) -> bool:
            if observed > end or (store.now.date() - observed).days > s.retention_days:
                self.excluded.append(key)
                return False
            return True

        self.dates: dict[str, date] = {}
        self.facts: dict[str, Any] = {"system." + k: v for k, v in p.system.model_dump().items()}
        self.sources: dict[str, set[str]] = defaultdict(set)
        self.findings: dict[str, list[str]] = defaultdict(list)
        self.risks: dict[str, list[str]] = defaultdict(list)
        self.high: set[str] = set()
        self.decisions: list[dict[str, Any]] = []
        self.unknown_risks = 0
        self.snapshots: dict[str, list[Any]] = defaultdict(list)
        self.inventory = Inventory(
            system=card(p.system, "submitted"), models=[card(m, "submitted") for m in p.models]
        )
        self.models = list(p.models)
        self.properties: dict[str, list[Any]] = defaultdict(list)
        self.snapshots["inventory"].append(p.system.model_dump(mode="json"))
        self.snapshots["dependencies"].append(p.system.dependencies)
        paths = store.paths
        if "static" in paths or "static" in store.live:
            try:
                scan = (
                    AssessmentRun.model_validate(store.live["static"])
                    if "static" in store.live
                    else AssessmentRun.model_validate_json(read_text(paths["static"]))
                )
            except ValueError:
                raise ConfigurationError("Invalid static report.") from None
            scanned = store.now.date() if "static" in store.live else p.inputs.scanned_on
            if not scanned:
                raise ConfigurationError("Missing scan date.")
            if retain("static", scanned):
                self.dates["static"] = scanned
                self.static(scan)
        if "evaluation" in paths or "evaluation" in store.live:
            evaluation = (
                EvaluationReport.model_validate(store.live["evaluation"])
                if "evaluation" in store.live
                else load(paths["evaluation"], EvaluationReport)
            )
            if retain("evaluation", evaluation.timestamp.date()):
                self.evaluation(evaluation, s)
        if "security" in paths or "security" in store.live:
            report = (
                SecurityReport.model_validate(store.live["security"])
                if "security" in store.live
                else load(paths["security"], SecurityReport)
            )
            if not retain("security", report.assessed_at.date()):
                report = report.model_copy(update={"records": []})
            else:
                self.dates["security"] = report.assessed_at.date()
            rules: dict[str, list[Status]] = defaultdict(list)
            for r in report.records:
                key = "security." + r.rule
                rules[key].append(r.status)
                self.findings[key].append(r.id)
            for key, states in rules.items():
                self.put(key, combine(states).value, "security")
            self.snapshots["security"].append(
                sorted((r.id, r.status.value) for r in report.records)
            )
        if "register" in paths or "register" in store.live:
            register = (
                RiskRegister.model_validate(store.live["register"])
                if "register" in store.live
                else load(paths["register"], RiskRegister)
            )
            if retain("register", register.evidence_timestamp.date()):
                self.register(register, s)
        self.derive(s)
        if set(self.excluded) & {"static", "evaluation"}:
            for key in ("approved", "versioned", "models.provider", "models.identifier"):
                self.facts[key] = None
        for key in paths:
            if key.startswith("tracked."):
                self.snapshots[key.split(".")[1]].append(store.hash(key))
        self.snapshots["policies"].append(
            p.model_dump(mode="json", exclude={"inputs", "models", "system", "evidence"})
        )

    def put(self, key: str, value: Any, *sources: str) -> None:
        self.facts[key] = value
        self.sources[key].update(sources)

    def add_model(self, model: ModelEntry, source: str) -> None:
        # Only enrich an unambiguous role/identifier match. Preserve contradictions.
        matches = [
            i
            for i, m in enumerate(self.models)
            if model.identifier
            and m.role == model.role
            and m.identifier == model.identifier
            and not (m.provider and model.provider and m.provider != model.provider)
            and not (m.revision and model.revision and m.revision != model.revision)
        ]
        if len(matches) == 1:
            i = matches[0]
            previous = self.models[i]
            old = self.inventory.models[i]
            updates = {}
            origins = dict(old.provenance)
            for key, value in model.model_dump().items():
                if value in (None, []):
                    continue
                current = getattr(previous, key)
                if current in (None, []):
                    updates[key] = value
                    origins[key] = source
                elif key == "evaluations":
                    updates[key] = sorted(set(current + value))
                    origins[key] = origins[key] + "+" + source
                elif current == value and source not in origins[key].split("+"):
                    origins[key] += "+" + source
            self.models[i] = previous.model_copy(update=updates)
            self.inventory.models[i] = Card(
                fields=sanitize(self.models[i].model_dump(mode="json")), provenance=origins
            )
            return
        self.inventory.models.append(card(model, source))
        self.models.append(model)

    def static(self, scan: AssessmentRun) -> None:
        self.put("grounding", scan.architecture.grounding.status, "static")
        for result in scan.results:
            key = "static." + result.rule_id
            status = result.status
            if status == Status.passed and (
                not result.assessed or result.unresolved or scan.inventory.diagnostics
            ):
                status = Status.not_assessed
            self.put(key, status.value, "static")
            self.findings[key].extend(f.fingerprint for f in result.findings)
        for c in scan.architecture.components:
            props = c.properties
            if c.kind in ("generation", "embedding", "reranker", "classifier"):
                identifier = (
                    props.get("model") or props.get("embedding_model") or props.get("model_name")
                )
                provider = props.get("provider")
                self.add_model(
                    ModelEntry(
                        role=cast(Role, c.kind),
                        identifier=str(identifier) if identifier else None,
                        provider=str(provider) if provider else None,
                    ),
                    "static." + c.detection,
                )
            for k, v in props.items():
                if v is not None:
                    self.properties[k].append(v)
            if c.kind in ("embedding", "retriever", "vector_store", "reranker", "chunking"):
                self.snapshots["embedding" if c.kind == "embedding" else "retrieval"].append(
                    [c.name, props]
                )
        for key, values in self.properties.items():
            self.put("config." + key, values, "static")
        for t in scan.inventory.technologies:
            self.snapshots["dependencies"].append(t.name)

    def evaluation(self, report: EvaluationReport, s: Settings) -> None:
        self.dates["evaluation"] = report.timestamp.date()
        for model in sorted({x.model for x in report.samples if x.model}):
            self.add_model(
                ModelEntry(role="generation", identifier=model, evaluations=[report.dataset_hash]),
                "evaluation",
            )
        for value in report.evaluator_models.values():
            name, _, revision = value.partition("@")
            provider, sep, model = name.partition("/")
            self.add_model(
                ModelEntry(
                    role="evaluator",
                    provider=provider if sep else None,
                    identifier=model if sep else name,
                    revision=revision or None,
                ),
                "evaluation",
            )
        self.snapshots["baseline"].append(
            [report.dataset_hash, report.evaluator_hash, report.metric_versions, report.thresholds]
        )
        checks = []
        for name, a in report.aggregates.items():
            valid = (
                bool(report.samples)
                and a.measured == len(report.samples)
                and a.cases > 0
                and not (a.errors or a.missing or a.skipped)
                and not report.execution.get("simulated_evaluator")
                and report.adapter_kind != "mock"
                and all(x.status == "ok" for x in report.samples)
                and not any(
                    v.startswith(name + ":") and "insufficient" in v for v in report.violations
                )
            )
            self.put("metric." + name, a.mean if valid else None, "evaluation")
        for name, limit in s.thresholds.items():
            mean = self.facts.get("metric." + name)
            checks.append(
                Status.not_assessed
                if mean is None or name not in METRICS
                else Status.passed
                if meets(name, mean, limit)
                else Status.failed
            )
        self.derived("quality", checks, "evaluation")

    def register(self, reg: RiskRegister, s: Settings) -> None:
        self.dates["register"] = reg.evidence_timestamp.date()
        scores = []
        for risk in reg.risks:
            risk_id = risk.id if re.fullmatch(r"risk-[0-9a-f]{24}", risk.id) else clean(risk.id)
            self.decisions.append(
                {
                    "id": risk_id,
                    "status": risk.status,
                    "owner": clean(risk.owner.role) if risk.owner else None,
                    "acceptance": sanitize(risk.acceptance.model_dump(mode="json"))
                    if risk.acceptance
                    else None,
                }
            )
            for f in risk.triggering_findings:
                self.risks[f].append(risk_id)
            rating = risk.assessment.residual or risk.assessment.inherent
            if not rating or risk.assessment.provisional:
                self.unknown_risks += 1
            else:
                scores.append(rating.score)
                if rating.priority.reaches(Severity.high) and risk.status != "accepted":
                    self.high.add(risk_id)
            self.snapshots["risks"].append(
                [risk.id, risk.status, risk.assessment.model_dump(mode="json")]
            )
        maximum = max(scores) if scores else None
        complete = not reg.incomplete and not self.unknown_risks
        self.put("risks.max", maximum if complete else None, "register")
        result = None if maximum is None or s.max_risk is None else maximum <= s.max_risk
        self.put("risk_limit", None if result and not complete else result, "register")
        self.findings["risk_limit"] = list(self.risks)

    def derived(self, key: str, checks: list[Status], *sources: str) -> None:
        result = combine(checks)
        self.put(
            key,
            result == Status.passed if result in (Status.passed, Status.failed) else None,
            *sources,
        )

    def derive(self, s: Settings) -> None:
        sources = sorted({"static", "evaluation"} & self.dates.keys())
        checks = []
        for attr, allowed in (
            ("identifier", s.approved_models),
            ("provider", s.approved_providers),
        ):
            items = [getattr(m, attr) for m in self.models]
            values = [v for v in items if v and clean(v) == v and "[" not in v]
            self.put("models." + attr, values if len(values) == len(items) else None, *sources)
            checks.append(
                Status.not_assessed
                if not allowed or not items
                else Status.failed
                if set(values) - set(allowed)
                else Status.passed
                if len(values) == len(items)
                else Status.not_assessed
            )
        self.derived("approved", checks, *sources)
        self.put(
            "versioned",
            all(bool(m.identifier and m.revision) for m in self.models) if self.models else None,
            *sources,
        )
        self.snapshots["models"].extend(
            m.model_dump(mode="json", exclude={"evaluations"}) for m in self.models
        )
        self.snapshots["embedding"].extend(
            m.model_dump(mode="json") for m in self.models if m.role == "embedding"
        )
        self.derived(
            "configuration",
            [
                evaluate(Condition(fact="config." + k, op="excludes", value=v), self.facts)
                for k, v in s.prohibited.items()
            ],
            "static",
        )

    def snapshot(self) -> dict[str, str]:
        return {key: fingerprint(items) for key, items in self.snapshots.items()}
