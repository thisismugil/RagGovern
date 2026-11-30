import os
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import Field, ValidationError, model_validator

from .exceptions import ConfigurationError
from .models import Kind, Model, Severity

CallableName = Annotated[str, Field(pattern=r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)*$", max_length=256)]


class Limits(Model):
    max_file_bytes: int = Field(default=512_000, gt=0, le=4_000_000)
    max_total_bytes: int = Field(default=32_000_000, gt=0, le=256_000_000)
    max_files: int = Field(default=4_000, gt=0, le=100_000)
    max_entries: int = Field(default=40_000, gt=0, le=500_000)
    max_nodes: int = Field(default=30_000, gt=0, le=100_000)


class RuleOverride(Model):
    severity: Severity | None = None
    limit: int | None = Field(default=None, gt=0)


class LogSettings(Model):
    level: Literal["WARNING", "INFO", "DEBUG"] = "WARNING"


class Settings(Model):
    project: Path = Path(".")
    architecture_file: Path | None = None
    role_bindings: dict[CallableName, Kind] = Field(default_factory=dict)
    include: tuple[str, ...] = ("**/*",)
    exclude: tuple[str, ...] = ()
    enabled_rules: tuple[str, ...] | None = None
    disabled_rules: tuple[str, ...] = ()
    severity_threshold: Severity = Severity.high
    overrides: dict[str, RuleOverride] = Field(default_factory=dict)
    limits: Limits = Field(default_factory=Limits)
    logging: LogSettings = Field(default_factory=LogSettings)
    output: Path | None = None


class Profile(Model):
    project: Path | None = None
    architecture_file: Path | None = None
    role_bindings: dict[CallableName, Kind] | None = None
    include: tuple[str, ...] | None = None
    exclude: tuple[str, ...] | None = None
    enabled_rules: tuple[str, ...] | None = None
    disabled_rules: tuple[str, ...] | None = None
    severity_threshold: Severity | None = None
    overrides: dict[str, RuleOverride] | None = None
    limits: Limits | None = None
    logging: LogSettings | None = None
    output: Path | None = None


class Config(Settings):
    version: Literal[1]
    profiles: dict[str, Profile] = Field(default_factory=dict)

    @model_validator(mode="after")
    def verify_profiles(self) -> Self:
        for profile in self.profiles.values():
            Settings.model_validate(
                merge(
                    self.model_dump(exclude={"version", "profiles"}),
                    profile.model_dump(exclude_unset=True),
                )
            )
        return self


def merge(base: dict[str, Any], layer: dict[str, Any]) -> dict[str, Any]:
    result = deepcopy(base)
    for key, value in layer.items():
        if isinstance(result.get(key), dict) and isinstance(value, dict):
            result[key] = merge(result[key], value)
        else:
            result[key] = value
    return result


def safe_yaml(text: str) -> Any:
    """Bound parser work and disallow graph aliases before safe construction."""
    depth = 0
    for count, event in enumerate(yaml.parse(text, Loader=yaml.SafeLoader)):
        if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            depth += 1
        elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth -= 1
        if isinstance(event, yaml.AliasEvent) or depth > 64 or count > 80_000:
            raise ValueError("Unsupported YAML complexity")
    return yaml.safe_load(text)


def load_config(
    path: Path | None = None,
    *,
    profile: str | None = None,
    environment: Mapping[str, str] | None = None,
    **cli: Any,
) -> Settings:
    env = os.environ if environment is None else environment
    base = Path.cwd()
    try:
        raw: Any = {"version": 1}
        if path is not None:
            if path.is_symlink() or not path.is_file():
                raise ConfigurationError("Select a regular configuration file.")
            with path.open("rb") as stream:
                data = stream.read(256_001)
            if len(data) > 256_000:
                raise ConfigurationError("Configuration exceeds 256000 bytes.")
            raw = safe_yaml(data.decode("utf-8-sig"))
            if (
                not isinstance(raw, dict)
                or type(raw.get("version")) is not int
                or raw["version"] != 1
            ):
                raise ConfigurationError("Configuration requires version: 1.")
            base = path.resolve().parent
        config = Config.model_validate(raw)
        values = config.model_dump(exclude={"version", "profiles"})
        selected = profile if profile is not None else env.get("RAGGUARD_PROFILE")
        if selected is not None:
            if selected not in config.profiles:
                raise ConfigurationError("Unknown assessment profile.")
            values = merge(values, config.profiles[selected].model_dump(exclude_unset=True))
        for key in ("project", "output"):
            if values[key] is not None:
                values[key] = base / values[key]
        for key in ("project", "severity_threshold", "output"):
            if (val := env.get("RAGGUARD_" + key.upper())) is not None:
                values[key] = val
        return Settings.model_validate(
            merge(values, {k: v for k, v in cli.items() if v is not None})
        )
    except ValidationError as exc:
        issue = exc.errors(include_input=False, include_context=False)[0]
        fields = (
            set(Config.model_fields) | set(Limits.model_fields) | {"level", "limit", "severity"}
        )
        location = ".".join(str(k) if k in fields else "*" for k in issue["loc"])
        raise ConfigurationError(f"Invalid setting {location} ({issue['type']}).") from None
    except ConfigurationError:
        raise
    except (yaml.YAMLError, OSError, ValueError, RecursionError, OverflowError) as exc:
        raise ConfigurationError(f"Cannot read configuration ({type(exc).__name__}).") from None


STARTER = """# Paths are relative to this file.
version: 1
project: .
severity_threshold: high
exclude: []
overrides:
  RG003:
    limit: 16000
profiles:
  ci:
    severity_threshold: medium
"""


def initialize(path: Path) -> None:
    try:
        with path.open("x", encoding="utf-8") as stream:
            stream.write(STARTER)
    except OSError:
        raise ConfigurationError(
            "Cannot create starter configuration. Choose a new writable path."
        ) from None
