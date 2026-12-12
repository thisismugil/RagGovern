"""Project normalized observations onto gates, scores and linked issues."""

from collections import defaultdict
from statistics import fmean
from typing import get_args

from ragguard.evaluation.data import fingerprint
from ragguard.models import Severity, Status
from ragguard.security.models import Category

from .contracts import Domain, Engine, Issue, Readiness, Results, Score, Workflow


def merge(states: list[Status]) -> Status:
    for state in (Status.error, Status.failed, Status.not_assessed, Status.skipped):
        if state in states:
            return state
    return Status.passed if Status.passed in states else Status.not_applicable


class Analysis:
    def __init__(self, w: Workflow) -> None:
        self.w = w
        self.items: dict[str, Issue] = {}
        self.checks: dict[str, Status] = {}
        self.failed: list[str] = []
        self.missing: list[str] = []
        self.values: dict[Domain, list[float | None]] = {k: [] for k in get_args(Domain)}
        self.excluded: dict[Domain, int] = defaultdict(int)

    def observe(self, domain: Domain, status: Status) -> None:
        if status == Status.not_applicable:
            self.excluded[domain] += 1
        else:
            self.values[domain].append(
                1.0 if status == Status.passed else 0.0 if status == Status.failed else None
            )

    def add(
        self,
        engine: Engine,
        rule: str,
        component: str,
        issue: str,
        severity: Severity,
        impact: str,
        fix: str,
        evidence: list[str],
        mandatory: bool = False,
        *,
        anchor: str = "",
        file: str | None = None,
        line: int | None = None,
        risks: list[str] | None = None,
        controls: list[str] | None = None,
    ) -> None:
        identity = fingerprint([engine, rule, component, anchor])[:32]
        old = self.items.get(identity)
        self.items[identity] = Issue(
            id=identity,
            engine=engine,
            rule=rule,
            component=component,
            issue=issue,
            severity=severity,
            impact=impact,
            fix=fix,
            evidence=sorted(set(evidence + (old.evidence if old else []))),
            mandatory=mandatory,
            file=file,
            line=line,
            risks=risks or [],
            controls=controls or [],
        )

    def collect(
        self,
        r: Results,
        states: dict[str, Status],
        security_threshold: Severity,
        fail_unknown: bool,
    ) -> None:
        self.missing.extend(
            key for key, state in states.items() if state not in (Status.passed, Status.failed)
        )
        if r.static:
            scan = r.static
            if scan.inventory.diagnostics:
                self.missing.append("scan.diagnostics")
            for rule in scan.results:
                status = rule.status
                if status == Status.passed and (not rule.assessed or rule.unresolved):
                    status = Status.not_assessed
                self.checks["static." + rule.rule_id] = status
                self.observe(
                    "reliability"
                    if rule.rule_id in ("RG001", "RG002", "RG008")
                    else "architecture",
                    status,
                )
                for f in rule.findings:
                    gate = bool(self.w.fail_static and f.severity.reaches(self.w.fail_static))
                    if gate:
                        self.failed.append(f.rule_id)
                    self.add(
                        "static",
                        f.rule_id,
                        f.evidence.file,
                        f.title,
                        f.severity,
                        f.impact,
                        f.remediation,
                        [f.fingerprint],
                        gate,
                        anchor=f.fingerprint,
                        file=f.evidence.file,
                        line=f.evidence.line,
                    )
            if not any(k.status in (Status.passed, Status.failed) for k in scan.results):
                self.missing.append("static.coverage")
        if r.evaluation:
            ev = r.evaluation
            simulated = bool(ev.execution.get("simulated_evaluator")) or ev.adapter_kind == "mock"
            if (
                simulated
                or ev.incomplete
                or not ev.samples
                or ev.origin == "synthetic"
                and not ev.reviewed
            ):
                self.missing.append("evaluation.coverage")
            for name, a in ev.aggregates.items():
                definition = ev.definitions[name]
                eligible = (
                    a.mean is not None and a.measured == len(ev.samples) > 0 and not simulated
                )
                errors = [v for v in ev.violations if v.startswith(name + ":")]
                state = (
                    Status.not_assessed
                    if not eligible or any("insufficient" in v for v in errors)
                    else Status.failed
                    if errors
                    else Status.passed
                )
                if name in ev.thresholds or errors:
                    self.checks["evaluation." + name] = state
                if definition.unit == "score":
                    domain: Domain = (
                        "retrieval"
                        if name
                        in (
                            "precision_at_k",
                            "recall_at_k",
                            "mrr",
                            "hit_rate_at_k",
                            "ndcg_at_k",
                            "map",
                            "semantic_retrieval_relevance",
                        )
                        else "reliability"
                        if name
                        in (
                            "request_success",
                            "timeout_rate",
                            "consistency",
                            "success_rate",
                            "failure_rate",
                        )
                        else "generation"
                    )
                    self.values[domain].append(
                        (1 - a.mean if definition.lower_better else a.mean)
                        if eligible and a.mean is not None
                        else None
                    )
                if errors:
                    (self.failed if state == Status.failed else self.missing).append(
                        "evaluation." + name
                    )
                    self.add(
                        "evaluation",
                        name,
                        "pipeline",
                        ", ".join(errors),
                        Severity.high,
                        "The measured population may fall below the agreed service standard.",
                        "Review the failed cases and rerun against the approved reference set.",
                        ["aggregates." + name, ev.dataset_hash],
                        True,
                    )
            if ev.comparison and not ev.comparison.compatible:
                self.missing.append("baseline.incompatible")
        if r.security:
            sec = r.security
            grouped: dict[str, list[Status]] = defaultdict(list)
            if sec.diagnostics:
                self.missing.append("security.diagnostics")
            for rec in sec.records:
                key = rec.source + "." + rec.rule
                if rec.source == "evaluation" and r.evaluation:
                    for item in self.items.values():
                        if (
                            item.engine == "evaluation"
                            and item.rule == rec.rule
                            and rec.id not in item.evidence
                        ):
                            item.evidence.append(rec.id)
                    continue
                grouped[key].append(rec.status)
                self.observe(
                    "privacy" if rec.category == Category.privacy else "security", rec.status
                )
                if (
                    rec.status == Status.error
                    or rec.rule == "ACTIVE.service"
                    and rec.status == Status.skipped
                    or fail_unknown
                    and rec.status in (Status.skipped, Status.not_assessed)
                ):
                    self.missing.append(key)
                if rec.status != Status.failed:
                    continue
                gate = rec.severity.reaches(security_threshold)
                if gate:
                    self.failed.append(key)
                self.add(
                    "security",
                    key,
                    rec.component,
                    rec.observation,
                    rec.severity,
                    rec.consequence,
                    rec.remediation,
                    [rec.id],
                    gate,
                    anchor=rec.id,
                    file=rec.evidence.file if rec.evidence.line else None,
                    line=rec.evidence.line,
                )
            for k, ss in grouped.items():
                self.checks["security." + k] = merge(ss)
            if not any(
                x.status in (Status.passed, Status.failed) and x.source != "evaluation"
                for x in sec.records
            ):
                self.missing.append("security.coverage")
        if r.risk:
            register = r.risk
            if register.incomplete:
                self.missing.append("risk.coverage")
            self.failed.extend(k for k in register.policy_violations if k != "coverage")
            for risk in register.risks:
                rating = risk.assessment.residual or risk.assessment.inherent
                self.add(
                    "risk",
                    risk.id,
                    risk.component,
                    risk.description,
                    rating.priority if rating else Severity.medium,
                    " ".join(risk.consequences),
                    risk.treatment.action,
                    risk.triggering_findings,
                    risk.id in register.policy_violations,
                    risks=[risk.id],
                )
            for key in register.closures:
                self.checks["risk." + key] = Status.passed
        if r.governance:
            gov = r.governance
            for row in gov.controls:
                key = "governance." + row.control
                self.checks[key] = row.policy
                if row.policy == Status.not_applicable:
                    self.excluded["governance"] += 1
                    self.excluded["evidence"] += 1
                    continue
                self.observe("governance", row.policy)
                self.values["evidence"].append(float(row.evidence_complete))
                if row.policy == Status.passed:
                    continue
                mandatory = row.control in gov.blockers or row.control in self.w.required_controls
                self.add(
                    "governance",
                    row.control,
                    row.scope,
                    row.objective + " — " + row.conclusion.value,
                    row.severity,
                    ", ".join(row.risks),
                    row.remediation,
                    row.evidence,
                    mandatory,
                    risks=row.risk_ids,
                    controls=[row.control],
                )
            for blocker in gov.blockers:
                (
                    self.missing
                    if self.checks.get("governance." + blocker) == Status.not_assessed
                    else self.failed
                ).append(blocker)
            if gov.deployment in (Status.error, Status.not_applicable):
                self.missing.append("governance.coverage")
        for control in self.w.required_controls:
            state = self.checks.get("governance." + control, Status.not_assessed)
            if state != Status.passed:
                (self.failed if state == Status.failed else self.missing).append(control)
        for item in self.items.values():
            if r.risk:
                item.risks.extend(
                    k.id
                    for k in r.risk.risks
                    if k.id not in item.risks and set(k.triggering_findings) & set(item.evidence)
                )
            if r.governance:
                item.controls.extend(
                    c.control
                    for c in r.governance.controls
                    if c.control not in item.controls and set(c.risk_ids) & set(item.risks)
                )

    def scores(self) -> Readiness:
        scores: dict[str, Score] = {}
        total = weight = 0.0
        for d, values in self.values.items():
            known = [v for v in values if v is not None]
            value = round(100 * fmean(known), 4) if known else None
            w = self.w.weights.get(d, 1)
            unknown = len(values) - len(known) if values or self.excluded[d] else 1
            scores[d] = Score(
                value=value,
                measured=len(known),
                unknown=unknown,
                excluded=self.excluded[d],
                weight=w,
            )
            if value is not None:
                total += w * value
                weight += w
            if d in self.w.minimum:
                if unknown or value is None:
                    self.missing.append(d + ".coverage")
                if value is not None and value < self.w.minimum[d]:
                    self.failed.append(d + ".minimum")
        if not weight:
            self.missing.append("no_measured_domains")
        return Readiness(
            outcome="does_not_meet_configured_gates"
            if self.failed
            else "insufficient_evidence"
            if self.missing
            else "meets_configured_gates",
            failed=sorted(set(self.failed)),
            missing=sorted(set(self.missing)),
            scores=scores,
            aggregate=round(total / weight, 2) if weight else None,
            domain_coverage=sum(x.value is not None for x in scores.values()) / len(scores),
        )
