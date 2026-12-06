import configparser
import json
import re
import tomllib
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import PurePosixPath
from typing import Any

from .analysis import Scalar, env_name, safe_value
from .catalog import CONFIG_KINDS, MODEL_PROVIDERS, PROPERTIES, technologies
from .config import safe_yaml
from .evidence import credential_field, digest, evidence, identifier
from .models import Evidence, RAGComponent, Technology

_REF = re.compile(r"\$\{([A-Za-z_]\w{0,127})(?::[-?][^}]*)?\}")
_PACKAGE = re.compile(r"^\s*([a-zA-Z0-9][\w.-]*)")


def parse_document(path: PurePosixPath, text: str) -> Any:
    if path.suffix.lower() in {".yaml", ".yml"}:
        return safe_yaml(text)
    if path.suffix.lower() == ".json" or path.name == "Pipfile.lock":
        return json.loads(text)
    if path.name == "setup.cfg":
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read_string(text)
        return {
            "requirements": cfg.get("options", "install_requires", fallback="").splitlines(),
            "extras": dict(cfg["options.extras_require"])
            if "options.extras_require" in cfg
            else {},
        }
    if path.name.startswith("requirements") and path.suffix == ".txt":
        return {"requirements": text.splitlines()}
    return tomllib.loads(text)


def dependencies(doc: dict[Any, Any], path: PurePosixPath) -> Iterator[str]:
    def strings(value: Any) -> Iterator[str]:
        if isinstance(value, list):
            yield from (s for s in value if isinstance(s, str))

    if path.name == "pyproject.toml":
        project = doc.get("project")
        if isinstance(project, dict):
            yield from strings(project.get("dependencies"))
            extras = project.get("optional-dependencies")
            if isinstance(extras, dict):
                for group in extras.values():
                    yield from strings(group)
        groups = doc.get("dependency-groups")
        if isinstance(groups, dict):
            for group in groups.values():
                yield from strings(group)
        tool = doc.get("tool")
        poetry = tool.get("poetry") if isinstance(tool, dict) else None
        if isinstance(poetry, dict) and isinstance(poetry.get("dependencies"), dict):
            yield from poetry["dependencies"]
    elif path.name in {"uv.lock", "poetry.lock", "pdm.lock"}:
        packages = doc.get("package")
        if isinstance(packages, list):
            for pkg in packages:
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                    yield pkg["name"]
    elif path.name == "Pipfile.lock":
        for group_name in ("default", "develop"):
            if isinstance(group := doc.get(group_name), dict):
                yield from group
    else:
        yield from strings(doc.get("requirements"))
        extras = doc.get("extras")
        if isinstance(extras, dict):
            for value in extras.values():
                if isinstance(value, str):
                    yield from value.splitlines()


def metadata(
    file: str,
    text: str,
    manifest: bool,
    max_nodes: int,
    *,
    observer: Callable[[str, object], None] | None = None,
) -> tuple[list[Technology], list[RAGComponent], set[str], list[Evidence]]:
    path = PurePosixPath(file)
    doc = parse_document(path, text)
    tech: list[Technology] = []
    components: list[RAGComponent] = []
    env: set[str] = set()
    secret_refs: list[Evidence] = []

    def detect(symbol: str, signal: str) -> None:
        for name in technologies(symbol):
            tech.append(
                Technology(
                    name=name,
                    detection="inferred",
                    confidence="medium",
                    evidence=evidence(file, signal + name),
                )
            )

    if manifest and isinstance(doc, dict):
        for dep in dependencies(doc, path):
            if isinstance(dep, str) and (match := _PACKAGE.match(dep)):
                detect(match[1], "dependency declaration: ")
    pending = [("", doc, 0)]
    count = 0
    occurrences: Counter[str] = Counter()
    while pending:
        key, obj, depth = pending.pop()
        count += 1
        if depth > 64 or count > max_nodes:
            raise ValueError("Configuration structure exceeds limits")
        if isinstance(obj, list):
            pending.extend((key, item, depth + 1) for item in reversed(obj))
        elif isinstance(obj, dict):
            if key in CONFIG_KINDS:
                occurrences[key] += 1
                props: dict[str, Scalar] = {}
                configured: set[str] = set()
                if CONFIG_KINDS[key] in {"generation", "embedding"}:
                    provider = obj.get("provider")
                    if isinstance(provider, str):
                        matches = MODEL_PROVIDERS.intersection(technologies(provider))
                        if len(matches) == 1:
                            props["provider"] = next(iter(matches))
                for field, value in obj.items():
                    if field in PROPERTIES:
                        prop = PROPERTIES[field]
                        configured.add(prop)
                        found, val = safe_value(prop, value)
                        if found and not (isinstance(value, str) and "${" in value):
                            props[prop] = val
                components.append(
                    RAGComponent(
                        id="n" + digest(file, key, str(occurrences[key]))[:24],
                        name=key,
                        kind=CONFIG_KINDS[key],
                        scope="<configuration>",
                        detection="inferred",
                        confidence="medium",
                        properties=props,
                        configured=sorted(configured),
                        evidence=evidence(file, "configuration section " + key),
                    )
                )
            for field, value in reversed(list(obj.items())):
                if isinstance(field, str):
                    if category := credential_field(field):
                        secret_refs.append(evidence(file, "Credential field: " + category))
                        if isinstance(value, str):
                            env.update(
                                identifier(m[1]) for m in _REF.finditer(value) if env_name(m[1])
                            )
                        continue
                    pending.append((field.lower(), value, depth + 1))
        elif isinstance(obj, str):
            env.update(identifier(m[1]) for m in _REF.finditer(obj) if env_name(m[1]))
            if key in {"provider", "framework", "backend", "vector_store", "vectorstore", "type"}:
                detect(obj, "configuration names ")
    if observer is not None and not manifest:
        observer(file, doc)
    return tech, components, env, secret_refs
