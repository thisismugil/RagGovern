"""Bounded local policy/report inputs and exclusive exports."""

import csv
import io
import json
from pathlib import Path
from typing import Any, TypeVar

import yaml

from ragguard.config import safe_yaml
from ragguard.evaluation.data import read_text
from ragguard.exceptions import ConfigurationError
from ragguard.models import Model

T = TypeVar("T", bound=Model)


def load(path: Path, model: type[T]) -> T:
    try:
        data = read_text(path)
        parsed = json.loads(data) if path.suffix.lower() == ".json" else safe_yaml(data)
        if (
            not isinstance(parsed, dict)
            or type(parsed.get("version")) is not int
            or parsed["version"] != 1
        ):
            raise ValueError("Expected schema version 1")
        return model.model_validate(parsed)
    except (ValueError, yaml.YAMLError, RecursionError) as exc:
        raise ConfigurationError(
            f"Invalid {model.__name__} input ({type(exc).__name__})."
        ) from None


def serialize(data: dict[str, Any], fmt: str, items: str) -> str:
    if fmt == "json":
        return json.dumps(data, indent=2, ensure_ascii=True, allow_nan=False)
    rows = data.get(items, [])
    if not rows:
        rows = [{k: v for k, v in data.items() if k != items}]
    stream = io.StringIO(newline="")

    def cell(value: object) -> str:
        s = (
            json.dumps(value, ensure_ascii=True)
            if isinstance(value, (list, dict))
            else str(value)
            if value is not None
            else ""
        )
        return (
            "'" + s
            if s.lstrip().startswith(("=", "+", "-", "@")) or s.startswith(("\r", "\n", "\t"))
            else s
        )

    keys = list(dict.fromkeys(k for row in rows for k in row))
    writer = csv.DictWriter(stream, fieldnames=keys)
    writer.writeheader()
    for row in rows:
        writer.writerow({k: cell(v) for k, v in row.items()})
    return stream.getvalue().rstrip("\r\n")


def write_new(path: Path, text: str) -> None:
    try:
        with path.open("x", encoding="utf-8", newline="") as f:
            try:
                f.write(text + "\n")
            except OSError:
                f.close()
                path.unlink(missing_ok=True)
                raise
    except OSError:
        raise ConfigurationError("Choose a new writable output path.") from None
