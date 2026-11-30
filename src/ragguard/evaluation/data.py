"""Bounded local inputs. Structural errors omit raw case data."""

import csv
import hashlib
import io
import json
import random
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from ragguard.config import safe_yaml
from ragguard.exceptions import ConfigurationError

from .contracts import Dataset, Split, Suite


def fingerprint(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


def read_text(path: Path) -> str:
    try:
        if not path.is_file():
            raise ConfigurationError("Expected a regular input file.")
        with path.open("rb") as stream:
            data = stream.read(16_777_217)
        if len(data) > 16_777_216:
            raise ConfigurationError("Evaluation input exceeds 16 MiB.")
        return data.decode("utf-8-sig")
    except (OSError, UnicodeError):
        raise ConfigurationError("Cannot read UTF-8 evaluation input.") from None


def invalid(exc: ValidationError, label: str) -> ConfigurationError:
    issue = exc.errors(include_input=False, include_context=False)[0]
    # Map keys can be private. Only render safe field names or array indices.
    fields = {
        "case_id",
        "query",
        "version",
        "dataset_version",
        "split",
        "origin",
        "cases",
        "metrics",
        "target",
        "budget",
        "adapter",
        "dataset",
        "source_ids",
        "documents",
        "model",
        "backend",
    }
    where = ".".join(str(x) if isinstance(x, int) or x in fields else "*" for x in issue["loc"])
    reason = "duplicate case_id" if "duplicate case_id" in issue["msg"] else issue["type"]
    return ConfigurationError(f"Invalid {label} at {where or 'document'} ({reason}).")


def load_suite(path: Path) -> Suite:
    try:
        return Suite.model_validate(safe_yaml(read_text(path)))
    except ValidationError as exc:
        raise invalid(exc, "suite") from None
    except ConfigurationError:
        raise
    except (ValueError, yaml.YAMLError, RecursionError):
        raise ConfigurationError("Invalid suite YAML.") from None


def load_dataset(path: Path) -> Dataset:
    raw = read_text(path)
    try:
        suffix = path.suffix.lower()
        if suffix == ".json":
            return Dataset.model_validate_json(raw)
        if suffix == ".jsonl":
            rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
        elif suffix == ".csv":
            rows = []
            for row in csv.DictReader(io.StringIO(raw)):
                decoded: dict[str, Any] = {}
                for key, value in row.items():
                    if value in (None, ""):
                        continue
                    decoded[key] = (
                        value
                        if key
                        in {
                            "dataset_version",
                            "case_id",
                            "query",
                            "expected_answer",
                            "split",
                            "origin",
                            "expected_json_type",
                        }
                        else json.loads(value)
                    )
                rows.append(decoded)
        else:
            raise ConfigurationError("Dataset must be JSON, JSONL or CSV.")
        if not rows:
            raise ConfigurationError("Dataset contains no cases.")
        envelope = {"version", "dataset_version", "split", "origin", "reviewed", "generation"}
        header = {k: v for k, v in rows[0].items() if k in envelope}
        cases = []
        for row in rows:
            if {k: v for k, v in row.items() if k in envelope} != header:
                raise ConfigurationError("Dataset rows disagree on version, provenance or split.")
            cases.append({k: v for k, v in row.items() if k not in envelope})
        return Dataset.model_validate({**header, "cases": cases})
    except ValidationError as exc:
        raise invalid(exc, "dataset") from None
    except ConfigurationError:
        raise
    except (ValueError, TypeError, AttributeError, csv.Error, RecursionError):
        raise ConfigurationError("Invalid dataset record or encoded CSV field.") from None


def select(
    data: Dataset, category: str | None, split: Split | None, sample: int | None, seed: int
) -> Dataset:
    if split and data.split != split:
        raise ConfigurationError("Dataset split differs from requested split.")
    cases = sorted(
        (c for c in data.cases if category is None or category in c.categories),
        key=lambda c: c.case_id,
    )
    if not cases:
        raise ConfigurationError("No test cases match the selection.")
    if sample and sample < len(cases):
        cases = sorted(random.Random(seed).sample(cases, sample), key=lambda c: c.case_id)
    return data.model_copy(update={"cases": cases})
