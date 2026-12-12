"""Separate technical predicates, design decisions and sustained operation."""

from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any
from uuid import uuid4

from ragguard.evaluation.data import fingerprint
from ragguard.exceptions import ConfigurationError
from ragguard.models import Model, Severity, Status
from ragguard.security.io import load

from .evidence import Manifest, Record, Store, authorized, clean, file_hash, sanitize
from .inventory import Inventory, Observations
from .policy import Assignment, Control, Policy, Profile, evaluate, read_policy


class Outcome(StrEnum):
    effective = "effective"
    ineffective = "ineffective"
    partially_effective = "partially_effective"
    not_tested = "not_tested"
    not_applicable = "not_applicable"
    insufficient_evidence = "insufficient_evidence"


class Period(Model):
    start: date
    end: date


class Assessment(Model):
    control: str
    domain: str
    objective: str
    requirement: str
    procedure: str
    scope: str
    period: Period
    severity: Severity
    owner: str | None
    frequency_days: int
    tracking: dict[str, Any]
    risks: list[str]
    risk_ids: list[str]
    expected: list[str]
    evidence: list[str]
    exceptions: list[dict[str, Any]]
    waived: bool
    limitations: list[str]
    technical: Status
    policy: Status
    design: Outcome
    operation: Outcome
    conclusion: Outcome
    remediation: str
    improved: bool
    evidence_complete: bool
    weight: float


class Frameworks(Model):
    version: int
    mappings: list[dict[str, Any]]


def mappings(p: Policy) -> list[dict[str, Any]]:
    rows = load(Path(__file__).with_name("frameworks.json"), Frameworks).mappings
    system = p.system
    for row in rows:
        row["alignment"] = "conceptual"
        if row["type"] == "legal obligation":
            contextual = (
                system.jurisdiction == "EU"
                and system.organization_role == "deployer"
                and system.high_risk is True
                and system.environment == "production"
                and system.purpose
                and system.geography
            )
            row["alignment"] = (
                "candidate_for_legal_review" if contextual else "applicability_not_established"
            )
    return rows


def coverage(rows: list[Assessment]) -> dict[str, Any]:
    applicable = [r for r in rows if r.conclusion != Outcome.not_applicable]
    n = len(applicable)
    tested = [
        r
        for r in applicable
        if r.conclusion not in (Outcome.insufficient_evidence, Outcome.not_tested)
    ]
    complete = sum(r.evidence_complete for r in applicable)
    defined = sum(r.design == Outcome.effective for r in applicable)
    effective = sum(r.conclusion == Outcome.effective for r in applicable)
    weight = sum(r.weight for r in applicable)
    score = (
        sum(r.weight for r in applicable if r.conclusion == Outcome.effective) / weight
        if weight
        else None
    )
    level = "not_applicable"
    if n:
        level = "initial"
        if defined == n:
            level = "defined"
            if effective == n:
                level = "implemented"
                if all(r.period.start < r.period.end for r in applicable):
                    level = (
                        "continuously_improved"
                        if all(r.improved for r in applicable)
                        else "monitored"
                    )
    return dict(
        total=len(rows),
        applicable=n,
        defined=defined,
        tested=len(tested),
        effective=effective,
        failed=sum(r.conclusion == Outcome.ineffective for r in applicable),
        partial=sum(r.conclusion == Outcome.partially_effective for r in applicable),
        untested=n - len(tested),
        missing_evidence=n - complete,
        control_coverage=defined / n if n else None,
        assessment_coverage=len(tested) / n if n else None,
        evidence_completeness=complete / n if n else None,
        weighted_effectiveness=score,
        level=level,
    )


class Report(Model):
    version: int = 1
    catalog_version: int = 1
    run_id: str
    timestamp: datetime
    profile: Profile
    period: Period
    next_review: date
    inventory: Inventory
    risk_decisions: list[dict[str, Any]]
    controls: list[Assessment]
    manifest: Manifest
    mappings: list[dict[str, Any]]
    maturity: dict[str, Any]
    snapshot: dict[str, str]
    changes: dict[str, list[str]]
    deployment_condition: Status
    deployment: Status
    blockers: list[str]
    limitations: list[str]


def continuity(records: list[Record], period: Period, days: int, count: int) -> bool:
    dates = sorted({r.observed for r in records if r.decision == "approved"})
    if not dates:
        return False
    if period.start == period.end:
        return (period.end - dates[-1]).days <= days
    if len(dates) < max(2, count) or len(
        {r.content_hash for r in records if r.decision == "approved"}
    ) < max(2, count):
        return False
    bounds = [period.start, *dates, period.end]
    return all((b - a).days <= days for a, b in zip(bounds, bounds[1:], strict=False))


class AssuranceRunner:
    def __init__(
        self,
        path: Path | str,
        profile: Profile = "production",
        *,
        extensions: tuple[Control, ...] = (),
    ) -> None:
        self.path = Path(path)
        self.policy, self.catalog = read_policy(self.path, extensions=extensions)
        self.input_hashes = {
            k: file_hash(v)
            for k, v in authorized(self.policy, self.path).items()
            if k == "policy" or k.startswith("catalog.")
        }
        self.profile = profile
        if profile not in self.policy.profiles:
            raise ConfigurationError("Profile not defined in policy.")
        self.settings = self.policy.profiles[profile]

    def run(
        self,
        *,
        start: date | None = None,
        end: date | None = None,
        controls: list[str] | None = None,
        domains: list[str] | None = None,
        previous: Report | None = None,
        reports: dict[str, Model | None] | None = None,
    ) -> Report:
        now = datetime.now(UTC)
        today = now.date()
        period = Period(start=start or end or today, end=end or today)
        if period.start > period.end or period.end > today:
            raise ConfigurationError("Invalid or future period.")
        p, s = self.policy, self.settings
        if set(controls or []) - {c.id for c in self.catalog} or set(domains or []) - {
            c.domain for c in self.catalog
        }:
            raise ConfigurationError("Unknown control or domain.")
        selected = [
            c
            for c in self.catalog
            if (not controls or c.id in controls) and (not domains or c.domain in domains)
        ]
        if not selected:
            raise ConfigurationError("Empty selection.")
        store = Store(uuid4().hex, now, authorized(p, self.path))
        if any(store.hash(k) != value for k, value in self.input_hashes.items()):
            raise ConfigurationError("Policy or catalog changed. Reload before assessment.")
        for key, value in (reports or {}).items():
            if key not in {"static", "evaluation", "security", "register"}:
                raise ConfigurationError("Invalid report type.")
            store.paths.pop(key, None)
            if value is not None:
                store.live[key] = value
                store.hashes[key] = fingerprint(value.model_dump(mode="json"))
        for key in ("static", "evaluation", "security", "register"):
            if key in store.paths:
                store.hash(key)
        obs = Observations(p, s, store, period.end)
        if any(
            file_hash(store.paths[k]) != v for k, v in store.hashes.items() if k not in store.live
        ):
            raise ConfigurationError("Assessment inputs changed during collection.")
        obs.snapshots["policies"].append(
            [self.profile, [c.model_dump(mode="json") for c in self.catalog]]
        )
        rows = [self.test(c, period, obs, store) for c in selected]
        total = coverage(rows)
        maturity = {
            "overall": total,
            "domains": {
                d: coverage([r for r in rows if r.domain == d])
                for d in sorted({c.domain for c in selected})
            },
            "unresolved_high_risks": sorted(obs.high) if "register" in obs.dates else None,
            "unrated_risks": obs.unknown_risks if "register" in obs.dates else None,
            "method": "Defined, tested and complete counts use all applicable controls. Weighted effectiveness counts only effective conclusions.",
        }
        blockers = [
            r.control
            for r in rows
            if (s.required is None or r.control in s.required)
            and not r.waived
            and r.policy not in (Status.passed, Status.not_applicable)
        ]
        limitations = [
            "Local evidence only. No certification, legal determination or independent audit.",
            "Review assertions, source scope, sample representativeness and identity require human verification.",
        ]
        if obs.excluded:
            limitations.append("After period or outside retention: " + ", ".join(obs.excluded))
        if len(selected) < len(self.catalog):
            limitations.append("Filtered review. Results cannot authorize a full deployment.")
            blockers.append("limited_scope")
        if p.system.environment and p.system.environment != self.profile:
            blockers.append("environment_mismatch")
        if s.minimum_coverage and (total["assessment_coverage"] or 0) < s.minimum_coverage:
            blockers.append("assessment_coverage")
        deployment_condition = Status.not_applicable
        if s.deployment:
            facts = self.current(obs, period, s.freshness_days)
            facts.update({"control." + r.control: r.policy.value for r in rows})
            for key in sorted(s.deployment.keys()):
                for source in sorted(obs.sources.get(key) or {"policy"}):
                    if (source in store.paths or source in store.live) and (
                        source == "policy" or source in obs.dates
                    ):
                        store.add(
                            "DEPLOYMENT",
                            source,
                            obs.dates.get(source, today),
                            facts={} if key.startswith("config.") else {key: facts.get(key)},
                            inferred=source == "static",
                        )
            deployment_condition = evaluate(s.deployment, facts)
            if deployment_condition != Status.passed:
                blockers.append("deployment_condition")
        snapshot = obs.snapshot()
        changes: dict[str, list[str]] = {}
        if previous:
            if (
                previous.inventory.system.fields["id"] != clean(p.system.id)
                or previous.profile != self.profile
            ):
                raise ConfigurationError("Incompatible system or profile.")
            for key in sorted(snapshot.keys() | previous.snapshot.keys()):
                if snapshot.get(key) != previous.snapshot.get(key):
                    changes[key] = [
                        c.id
                        for c in self.catalog
                        if key in c.tracks or key in ("inventory", "policies")
                    ]
        deployment = (
            Status.error
            if deployment_condition == Status.error or any(r.policy == Status.error for r in rows)
            else Status.failed
            if blockers
            else Status.passed
        )
        if not total["applicable"] and not blockers:
            deployment = Status.not_applicable
        return Report(
            run_id=store.run_id,
            timestamp=now,
            profile=self.profile,
            period=period,
            next_review=period.end + timedelta(days=s.interval_days),
            inventory=obs.inventory,
            risk_decisions=obs.decisions,
            controls=rows,
            manifest=store.export(),
            mappings=mappings(p),
            maturity=maturity,
            snapshot=snapshot,
            changes=changes,
            deployment_condition=deployment_condition,
            deployment=deployment,
            blockers=blockers,
            limitations=limitations,
        )

    def current(self, obs: Observations, period: Period, days: int) -> dict[str, Any]:
        return {
            k: v
            for k, v in obs.facts.items()
            if all(
                src in obs.dates
                and 0 <= (period.end - obs.dates[src]).days <= days
                and (period.start == period.end or obs.dates[src] >= period.start)
                for src in obs.sources.get(k, set())
            )
        }

    def test(self, c: Control, period: Period, obs: Observations, store: Store) -> Assessment:
        p, s = self.policy, self.settings
        today = store.now.date()
        a = s.assignments.get(c.id, Assignment())
        frequency = a.frequency_days or c.frequency_days
        days = min(s.freshness_days, frequency)
        facts = self.current(obs, period, days)
        applies = a.applies_when or c.applicability
        applicable = evaluate(applies, facts)
        keys = applies.keys() | (c.test.keys() if c.test else set())
        if "quality" in keys:
            keys.update("metric." + k for k in s.thresholds)
        if "approved" in keys:
            keys.update(("models.identifier", "models.provider"))
        if "configuration" in keys:
            keys.update("config." + k for k in s.prohibited)
        if "risk_limit" in keys:
            keys.add("risks.max")
        sources = {src for key in keys for src in obs.sources.get(key, set())}
        limits = []
        evidence = []
        findings = []
        for source in sorted(sources | {"policy"}):
            observed = obs.dates.get(source, today)
            if source != "policy" and (
                source not in obs.dates
                or (today - observed).days > s.retention_days
                or observed > period.end
            ):
                limits.append("Report unavailable, outside retention or after period: " + source)
                for k in keys:
                    if source in obs.sources.get(k, set()):
                        facts.pop(k, None)
                continue
            relevant = sorted(
                k
                for k in keys
                if source in obs.sources.get(k, ())
                or (source == "policy" and not obs.sources.get(k))
            )
            links = [f for k in relevant for f in obs.findings.get(k, [])]
            findings.extend(links)
            values = {k: facts.get(k) for k in relevant if not k.startswith("config.")}
            if source == "policy" and c.id == "GEN01":
                values["thresholds"] = s.thresholds
            if source == "policy" and c.id == "MON01":
                values["max_risk"] = s.max_risk
            evidence.append(
                store.add(
                    c.id,
                    source,
                    observed,
                    facts=values,
                    findings=links,
                    inferred=source == "static",
                ).id
            )
        if (
            "register" in obs.dates
            and "register" not in sources
            and any(f in obs.risks for f in findings)
        ):
            evidence.append(
                store.add(
                    c.id,
                    "register",
                    obs.dates["register"],
                    findings=[f for f in findings if f in obs.risks],
                ).id
            )
        for key in store.paths:
            if key.startswith("catalog.") or (
                key.startswith("tracked.") and key.split(".")[1] in c.tracks
            ):
                evidence.append(store.add(c.id, key, today).id)
        submissions = []
        for i, item in enumerate(p.evidence):
            if item.control != c.id:
                continue
            if item.observed > period.end or (today - item.observed).days > s.retention_days:
                limits.append("Submission outside retention or after period.")
                continue
            rec = store.add(c.id, f"submission.{i}", item.observed, submission=item)
            evidence.append(rec.id)
            if item.phase == "operation" and period.start != period.end:
                if item.observed < period.start:
                    continue
            elif (period.end - item.observed).days > days:
                limits.append("Stale submission.")
                continue
            submissions.append(rec)
        approvals = []
        for x in p.exceptions:
            if x.control == c.id and x.profile == self.profile:
                approvals.append(
                    {
                        **sanitize(x.model_dump(mode="json")),
                        "active": x.approved <= today < x.expires
                        and x.approved <= period.end < x.expires,
                    }
                )
        required = set(a.evidence)
        if c.automation != "automated":
            required.update(c.expected)
        design_docs = [
            r for r in submissions if r.phase == "design" and r.kind in c.expected + ["design"]
        ]
        operating = [
            r
            for r in submissions
            if r.phase == "operation" and r.kind in required | set(c.expected)
        ]
        design = (
            Outcome.ineffective
            if any(r.decision == "rejected" for r in design_docs)
            else Outcome.effective
            if any(r.decision == "approved" for r in design_docs)
            else Outcome.insufficient_evidence
        )
        if s.require_owners and not a.owner:
            limits.append("Assign a named control owner.")
            if design == Outcome.effective:
                design = Outcome.partially_effective
        technical = evaluate(c.test, facts) if c.test else Status.not_assessed
        tech_ok = c.test is None or technical == Status.passed
        if c.test and not tech_ok:
            limits.append("Technical predicate did not pass. Check source coverage and freshness.")
        if design == Outcome.insufficient_evidence:
            limits.append("Design approval required.")
        history = period.start < period.end
        if history:
            required.update(c.expected)
        satisfied = {
            kind
            for kind in required
            if continuity(
                [r for r in operating if r.kind == kind], period, days, s.minimum_observations
            )
        }
        if required - satisfied:
            limits.append(
                "Missing or discontinuous operating reviews: "
                + ", ".join(sorted(required - satisfied))
            )
        count = len({r.content_hash for r in operating if r.decision == "approved"}) + int(
            c.test is not None and tech_ok
        )
        complete = required == satisfied and count >= s.minimum_evidence
        if count < s.minimum_evidence:
            limits.append("Minimum operating evidence not reached.")
        if design == Outcome.ineffective:
            limits.append("Reviewer rejected the control design.")
        if any(r.decision == "rejected" for r in operating):
            limits.append("Reviewer rejected operating evidence.")
        if technical == Status.failed or any(r.decision == "rejected" for r in operating):
            operation = Outcome.ineffective
        elif tech_ok and complete:
            operation = Outcome.effective
        elif satisfied or count:
            operation = Outcome.partially_effective
        elif not operating and not c.test:
            operation = Outcome.not_tested
        else:
            operation = Outcome.insufficient_evidence
        policy: Status
        if applicable != Status.passed:
            design = operation = conclusion = (
                Outcome.not_applicable
                if applicable == Status.failed
                else Outcome.insufficient_evidence
            )
            technical = policy = (
                Status.not_applicable if applicable == Status.failed else applicable
            )
            limits = [
                "Applicability excluded by policy."
                if applicable == Status.failed
                else "Applicability requires review."
            ]
        else:
            if Outcome.ineffective in (design, operation):
                conclusion = Outcome.ineffective
            elif design == operation == Outcome.effective:
                conclusion = Outcome.effective
            elif operation == Outcome.not_tested:
                conclusion = Outcome.not_tested
            elif design == Outcome.partially_effective or operation == Outcome.partially_effective:
                conclusion = Outcome.partially_effective
            else:
                conclusion = Outcome.insufficient_evidence
            policy = (
                Status.error
                if technical == Status.error
                else Status.failed
                if conclusion == Outcome.ineffective or (s.require_owners and not a.owner)
                else Status.passed
                if conclusion == Outcome.effective
                else Status.not_assessed
            )
        return Assessment(
            control=c.id,
            domain=c.domain,
            objective=clean(c.objective),
            requirement=clean(c.requirement),
            procedure=clean(c.procedure),
            scope=clean(p.system.id) + "/" + self.profile,
            period=period,
            severity=a.severity or c.severity,
            owner=clean(a.owner) if a.owner else None,
            frequency_days=frequency,
            tracking=sanitize(a.model_dump(mode="json", include={"status", "due", "review"})),
            risks=[clean(r) for r in c.risks],
            risk_ids=sorted({rid for f in findings for rid in obs.risks.get(f, [])}),
            expected=sorted(set(c.expected) | required),
            evidence=evidence,
            exceptions=approvals,
            waived=any(x["active"] for x in approvals)
            and policy in (Status.failed, Status.not_assessed),
            limitations=limits,
            technical=technical,
            policy=policy,
            design=design,
            operation=operation,
            conclusion=conclusion,
            remediation=clean(c.remediation),
            improved=any(
                r.phase == "improvement" and r.decision == "approved" for r in submissions
            ),
            evidence_complete=design in (Outcome.effective, Outcome.ineffective)
            and complete
            and (not c.test or technical in (Status.failed, Status.passed)),
            weight=s.weights.get(c.domain, 1),
        )
