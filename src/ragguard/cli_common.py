"""CLI output and error conventions shared by static and runtime commands."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from enum import StrEnum

import typer

from ragguard.exceptions import ConfigurationError


class Format(StrEnum):
    text = "text"
    json = "json"


@contextmanager
def boundary(fmt: str) -> Iterator[None]:
    try:
        yield
    except typer.Exit:
        raise
    except Exception as exc:
        message = str(exc) if isinstance(exc, ConfigurationError) else "Internal assessment error."
        typer.echo(json.dumps({"error": message}) if fmt == "json" else message, err=True)
        raise typer.Exit(2 if isinstance(exc, ConfigurationError) else 3) from None
