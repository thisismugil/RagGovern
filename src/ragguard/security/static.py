"""Passive rules over the same bounded syntax trees and configuration as discovery."""

import ast
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable

from ragguard.config import RuleOverride, Settings
from ragguard.discovery import StaticScanner
from ragguard.evidence import credential_field, evidence
from ragguard.models import Evidence, RuleInfo, Severity, Snapshot, Status
from ragguard.rules import Check, RuleRegistry, StaticRule, builtin_rules

from .models import Category, Record, record
from .privacy import Privacy

# ID, title, technical severity, taxonomy, potential consequence, remediation.
CATALOG = (
    (
        "SG001",
        "Credential-like literal",
        "high",
        Category.privacy,
        "A reusable credential could be disclosed.",
        "Move credential material into a secret manager and review rotation.",
    ),
    (
        "SG002",
        "Object deserialization",
        "high",
        Category.security,
        "Untrusted serialized data may trigger interpreter behavior.",
        "Use a data-only format or validate a trusted artifact before loading.",
    ),
    (
        "SG003",
        "Dynamic Python execution",
        "high",
        Category.security,
        "Untrusted expressions could execute with application privileges.",
        "Replace dynamic evaluation with a constrained parser.",
    ),
    (
        "SG004",
        "Certificate verification disabled",
        "high",
        Category.security,
        "The remote peer may be unauthenticated.",
        "Enable certificate verification and configure the trust store.",
    ),
    (
        "SG005",
        "API authentication disabled",
        "high",
        Category.security,
        "An application endpoint may lack identity enforcement.",
        "Identify the enforcing boundary and verify its policy.",
    ),
    (
        "SG006",
        "Request limit explicitly disabled",
        "medium",
        Category.resilience,
        "Large requests may exhaust service resources.",
        "Configure and test finite request and concurrency limits.",
    ),
    (
        "SG007",
        "Input validation disabled",
        "medium",
        Category.security,
        "Unvalidated inputs may reach downstream components.",
        "Validate the request schema at the ingress boundary.",
    ),
    (
        "SG008",
        "Unrestricted ingestion setting",
        "medium",
        Category.quality,
        "Unreviewed content may enter the knowledge base.",
        "Restrict ingestion sources and require provenance.",
    ),
    (
        "SG009",
        "Retrieval access control disabled",
        "high",
        Category.privacy,
        "Retrieval may expose documents outside a user's scope.",
        "Verify tenant and document authorization at retrieval.",
    ),
    (
        "SG010",
        "Output escaping disabled",
        "medium",
        Category.security,
        "Untrusted output may be interpreted by a downstream consumer.",
        "Apply output encoding for the actual delivery context.",
    ),
    (
        "SG011",
        "Retention control disabled",
        "medium",
        Category.privacy,
        "Data may be retained beyond its approved lifetime.",
        "Record retention requirements and verify expiry.",
    ),
    (
        "SG012",
        "Deletion control disabled",
        "medium",
        Category.privacy,
        "Deleted source material may persist in derived stores.",
        "Verify deletion propagation through indexes and backups.",
    ),
)
FIELDS = {
    "verify_tls": "SG004",
    "tls_verify": "SG004",
    "require_authentication": "SG005",
    "authentication_required": "SG005",
    "validate_input": "SG007",
    "validate_documents": "SG008",
    "tenant_isolation": "SG009",
    "enforce_acl": "SG009",
    "document_authorization": "SG009",
    "metadata_filtering": "SG009",
    "escape_output": "SG010",
    "retention_enabled": "SG011",
    "deletion_enabled": "SG012",
}


def field_rule(key: str, value: object) -> str | None:
    k = key.casefold()
    if (
        credential_field(k)
        and isinstance(value, str)
        and value.strip()
        and not value.startswith(("${", "env:", "[REDACTED]"))
    ):
        return "SG001"
    if value is False:
        return FIELDS.get(k)
    if k in {"max_request_bytes", "max_requests", "max_concurrency"} and (
        value is None or type(value) is int and isinstance(value, int) and value <= 0
    ):
        return "SG006"
    if k == "allow_untrusted_sources" and value is True:
        return "SG008"
    return None


class Collector:
    def __init__(self, privacy: Privacy) -> None:
        self.privacy = privacy
        self.hits: dict[str, list[Check]] = defaultdict(list)
        self.counts: Counter[tuple[str, str]] = Counter()

    def collect(self, file: str, obj: object) -> None:
        file = self.privacy.clean(file)

        def emit(rule: str | None, line: int | None = None) -> None:
            if rule:
                self.counts[(file, rule)] += 1
                ev = evidence(file, "Matched " + rule + " structural condition", line)
                self.hits[rule].append(
                    Check(ev, str(self.counts[(file, rule)]), "issue", ev.signal)
                )

        if isinstance(obj, ast.Module):
            aliases: dict[str, str] = {}
            for n in ast.walk(obj):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        aliases[a.asname or a.name] = a.name
                elif isinstance(n, ast.ImportFrom):
                    for a in n.names:
                        aliases[a.asname or a.name] = (n.module or "") + "." + a.name
            for n in ast.walk(obj):
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(n.value, ast.Constant):
                    for target in n.targets if isinstance(n, ast.Assign) else [n.target]:
                        if isinstance(target, (ast.Name, ast.Attribute)):
                            emit(
                                field_rule(
                                    target.id if isinstance(target, ast.Name) else target.attr,
                                    n.value.value,
                                ),
                                n.lineno,
                            )
                elif isinstance(n, ast.Call):
                    parts = []
                    func = n.func
                    while isinstance(func, ast.Attribute):
                        parts.append(func.attr)
                        func = func.value
                    if isinstance(func, ast.Name):
                        name = ".".join([aliases.get(func.id, func.id), *reversed(parts)])
                        if name in {
                            "pickle.load",
                            "pickle.loads",
                            "dill.load",
                            "dill.loads",
                            "joblib.load",
                        }:
                            emit("SG002", n.lineno)
                        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                            emit("SG003", n.lineno)
                        for kw in n.keywords:
                            if not kw.arg or not isinstance(kw.value, ast.Constant):
                                continue
                            if (
                                kw.arg == "verify"
                                and kw.value.value is False
                                and name.split(".")[0] in {"requests", "httpx"}
                            ):
                                emit("SG004", n.lineno)
                            else:
                                emit(field_rule(kw.arg, kw.value.value), n.lineno)
            return
        stack = [obj]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                for key, val in item.items():
                    if isinstance(key, str):
                        code = field_rule(key, val)
                        if code:
                            emit(code)
                        elif key.casefold() in FIELDS and val is True:
                            code = FIELDS[key.casefold()]
                            ev = evidence(file, "Declared enabled setting: " + key.casefold())
                            self.hits[code].append(Check(ev, key.casefold(), "pass"))
                    stack.append(val)
            elif isinstance(item, list):
                stack.extend(item)

    def rules(self) -> tuple[StaticRule, ...]:
        def detector(code: str) -> Callable[[Snapshot, int], Iterable[Check]]:
            def detect(s: Snapshot, limit: int) -> Iterable[Check]:
                return self.hits.get(code, [])

            return detect

        rules = [
            StaticRule(
                RuleInfo(
                    id=code,
                    title=title,
                    category=category.value,
                    description=title,
                    severity=Severity(severity),
                    rationale=impact,
                    detection_logic="Inspect supported calls and explicit literal settings.",
                    remediation=fix,
                    confidence="medium",
                ),
                detector(code),
            )
            for code, title, severity, category, impact, fix in CATALOG
        ]
        return (*rules, *(r for r in builtin_rules() if r.info.id in {"RG007", "RG009"}))


def scan_static(
    settings: Settings, privacy: Privacy, selected: tuple[str, ...] | None = None
) -> tuple[list[Record], list[Evidence]]:
    collector = Collector(privacy)
    snapshot = StaticScanner(collector.collect).discover(settings)
    registry = RuleRegistry(collector.rules())
    registry.validate(Settings(enabled_rules=selected))
    records = []
    categories = {row[0]: row[3] for row in CATALOG} | {
        "RG007": Category.security,
        "RG009": Category.privacy,
    }
    for rule in registry.rules:
        info = rule.info
        if selected is not None and info.id not in selected:
            continue
        result = rule.evaluate(snapshot, RuleOverride())
        for f in result.findings:
            ev = f.evidence.model_copy(
                update={
                    "file": privacy.clean(f.evidence.file),
                    "signal": privacy.clean(f.evidence.signal),
                }
            )
            records.append(
                record(
                    info.id,
                    categories[info.id],
                    ev.file,
                    Status.failed,
                    info.title,
                    info.rationale,
                    info.remediation,
                    ev,
                    anchor=f.fingerprint,
                    severity=f.severity,
                    classification=f.classification,
                )
            )
        if not result.findings:
            records.append(
                record(
                    info.id,
                    categories[info.id],
                    "project",
                    Status.passed if result.status == Status.passed else Status.not_assessed,
                    "Observed a recognized safe setting or call at the assessed sites."
                    if result.status == Status.passed
                    else "No conclusive evidence for this rule.",
                    info.rationale,
                    info.remediation,
                    evidence(".", "Static rule coverage"),
                    severity=info.severity,
                    classification="manual_review",
                )
            )
    diagnostics = [
        e.model_copy(update={"file": privacy.clean(e.file), "signal": privacy.clean(e.signal)})
        for e in snapshot.inventory.diagnostics
    ]
    return records, diagnostics
