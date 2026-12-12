"""Content-addressed local references. No artifact paths are resolved from manifests."""

import hashlib
from datetime import date, datetime
from pathlib import Path
from typing import Any, Literal

from ragguard.evaluation.data import fingerprint
from ragguard.exceptions import ConfigurationError
from ragguard.models import Model
from ragguard.security.privacy import Privacy

from .policy import Policy, Sampling, Submission


def clean(value: str) -> str:
    return Privacy().clean(value)


def sanitize(value: Any) -> Any:
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, dict):
        return {k: sanitize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    return value


def file_hash(path: Path) -> str:
    try:
        if not path.is_file():
            raise OSError
        with path.open("rb") as file:
            data = file.read(16_777_217)
        if not data.strip() or len(data) > 16_777_216:
            raise OSError
        return hashlib.sha256(data).hexdigest()
    except OSError:
        raise ConfigurationError("Expected a nonempty local artifact up to 16 MiB.") from None


def authorized(policy: Policy, path: Path) -> dict[str, Path]:
    paths = {"policy": path}
    for key in ("static", "evaluation", "security", "register"):
        file = getattr(policy.inputs, "risk_register" if key == "register" else key)
        if file:
            paths[key] = path.parent / file
    for i, row in enumerate(policy.evidence):
        paths[f"submission.{i}"] = path.parent / row.path
    for key, files in policy.inputs.tracked.items():
        for i, file in enumerate(files):
            paths[f"tracked.{key}.{i}"] = path.parent / file
    for i, file in enumerate(policy.catalogs):
        paths[f"catalog.{i}"] = path.parent / file
    return paths


class Record(Model):
    id: str
    run_id: str
    control: str
    source: str
    collected_at: datetime
    observed: date
    method: Literal["report_import", "document_inspection", "configuration", "artifact_digest"]
    provenance: Literal["automatic", "submitted", "inferred", "independently_verified"]
    content_hash: str
    kind: str
    phase: str
    decision: str
    reviewer: str | None = None
    independent_reference: str | None = None
    sampling: Sampling | None = None
    findings: list[str]
    facts: dict[str, Any]

    def digest(self) -> str:
        return fingerprint(self.model_dump(mode="json", exclude={"id"}))


class Manifest(Model):
    version: Literal[1] = 1
    run_id: str
    records: list[Record]
    checksum: str

    def verify(self, paths: dict[str, Path] | None = None) -> bool:
        if not self.records or len({r.id for r in self.records}) != len(self.records):
            return False
        if self.checksum != fingerprint([self.run_id, *[r.id for r in self.records]]):
            return False
        checked: dict[str, str] = {}
        for r in self.records:
            if r.run_id != self.run_id or r.id != r.digest():
                return False
            if paths is not None:
                if r.source not in paths:
                    return False
                if r.source not in checked:
                    checked[r.source] = file_hash(paths[r.source])
                if r.content_hash != checked[r.source]:
                    return False
        return True


class Store:
    def __init__(self, run_id: str, now: datetime, paths: dict[str, Path]) -> None:
        self.run_id = run_id
        self.now = now
        self.paths = paths
        self.live: dict[str, Model] = {}
        self.hashes: dict[str, str] = {}
        self.records: dict[str, Record] = {}

    def hash(self, key: str) -> str:
        if key not in self.hashes:
            self.hashes[key] = file_hash(self.paths[key])
        return self.hashes[key]

    def add(
        self,
        control: str,
        source: str,
        observed: date,
        *,
        submission: Submission | None = None,
        facts: dict[str, Any] | None = None,
        findings: list[str] | None = None,
        inferred: bool = False,
    ) -> Record:
        s = submission
        config = source == "policy" or source.startswith("catalog.")
        r = Record(
            id="",
            run_id=self.run_id,
            control=control,
            source=("run." + source if source in self.live else source),
            collected_at=self.now,
            observed=observed,
            method="document_inspection"
            if s
            else "configuration"
            if config
            else "artifact_digest"
            if source.startswith("tracked.")
            else "report_import",
            provenance="independently_verified"
            if s and s.independent_reference
            else "submitted"
            if s or config
            else "inferred"
            if inferred
            else "automatic",
            kind=s.kind if s else source,
            phase=s.phase if s else "observation",
            decision=s.decision if s else "observed",
            reviewer=clean(s.reviewer) if s and s.reviewer else None,
            independent_reference=clean(s.independent_reference)
            if s and s.independent_reference
            else None,
            sampling=Sampling.model_validate(sanitize(s.sampling.model_dump()))
            if s and s.sampling
            else None,
            content_hash=self.hash(source),
            facts=sanitize(facts or {}),
            findings=[clean(f) for f in findings or []],
        )
        r = r.model_copy(update={"id": r.digest()})
        self.records[r.id] = r
        return r

    def export(self) -> Manifest:
        return Manifest(
            run_id=self.run_id,
            records=list(self.records.values()),
            checksum=fingerprint([self.run_id, *self.records]),
        )
