import configparser
import fnmatch
import os
import stat
import tokenize
from collections.abc import Callable
from pathlib import Path

import yaml

from .analysis import SourceAnalyzer, parse_python
from .config import Settings
from .evidence import evidence, redact
from .exceptions import ConfigurationError
from .metadata import metadata
from .models import (
    ArchitectureGraph,
    Evidence,
    FileEntry,
    Observation,
    ProjectInventory,
    RAGComponent,
    Relationship,
    Snapshot,
    Technology,
)
from .pipeline import PipelineDeclaration, assess_grounding

_BLOCKED = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        ".env",
        ".tox",
        ".nox",
        "node_modules",
        "__pycache__",
        "build",
        "dist",
        "generated",
        "vendor",
        "site-packages",
        "dist-packages",
        ".aws",
        ".ssh",
        ".gnupg",
        ".azure",
        ".kube",
        ".config",
        ".docker",
        "secrets",
        "credentials",
        ".cache",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".codex",
        ".agents",
        ".idea",
    }
)
_MANIFEST = frozenset(
    {"pyproject.toml", "setup.cfg", "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"}
)


def protected(name: str) -> bool:
    s = name.casefold()
    return (
        s in _BLOCKED
        or s.startswith((".env", ".venv", "credentials.", "secrets.", "service-account"))
        or s.endswith((".egg-info", ".dist-info", "_pb2.py", "_pb2_grpc.py", ".generated.py"))
        or s in {"id_rsa", "id_ed25519"}
    )


def linked(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(
        getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def matches(path: str, patterns: tuple[str, ...]) -> bool:
    return any(
        fnmatch.fnmatchcase(path, p)
        or (p.startswith("**/") and fnmatch.fnmatchcase(path, p[3:]))
        or (p.endswith("/**") and path == p[:-3])
        for p in patterns
    )


def file_kind(path: Path) -> str | None:
    name, ext = path.name.lower(), path.suffix.lower()
    if name in _MANIFEST or name.startswith("requirements") and ext == ".txt":
        return "manifest"
    if ext == ".py":
        return "python"
    if name == "dockerfile" or name.startswith("dockerfile.") or ext == ".dockerfile":
        return "container"
    if ext in {".toml", ".json", ".yaml", ".yml"}:
        return "configuration"
    if ext in {".md", ".rst", ".txt"} or name == "readme":
        return "documentation"
    return None


class StaticScanner:
    def __init__(self, observer: Callable[[str, object], None] | None = None) -> None:
        self.observer = observer

    def discover(self, settings: Settings) -> Snapshot:
        path = settings.project.absolute()
        try:
            if any(linked(p.lstat()) for p in (path, *path.parents)) or not path.is_dir():
                raise ConfigurationError(
                    "Project must be a regular directory without linked ancestors."
                )
            root = path.resolve(strict=True)
            if any(protected(part) for part in root.parts) or (root / "pyvenv.cfg").is_file():
                raise ConfigurationError("Project is a protected directory.")
        except OSError:
            raise ConfigurationError("Project directory is inaccessible.") from None
        files: list[FileEntry] = []
        diagnostics: list[Evidence] = []
        tech: list[Technology] = []
        components: list[RAGComponent] = []
        edges: list[Relationship] = []
        observations: list[Observation] = []
        secrets: list[Evidence] = []
        env: set[str] = set()
        limits = settings.limits
        total = entries = 0
        halted = False
        pending = [root]
        returned: dict[str, str] = {}
        imports: dict[str, tuple[str, Evidence]] = {}
        manifest = settings.architecture_file
        if manifest is not None and (
            manifest.anchor or ".." in manifest.parts or manifest.suffix.lower() != ".json"
        ):
            raise ConfigurationError("architecture_file must select a project-relative JSON file.")
        read_manifest = False
        output = settings.output.absolute() if settings.output else None
        while pending and not halted:
            directory = pending.pop()
            try:
                children = []
                with os.scandir(directory) as it:
                    for entry in it:
                        entries += 1
                        if entries > limits.max_entries:
                            diagnostics.append(evidence(".", "Directory entry limit reached"))
                            halted = True
                            break
                        children.append(Path(entry.path))
                if halted:
                    break
            except OSError:
                diagnostics.append(
                    evidence(directory.relative_to(root).as_posix(), "Directory unreadable")
                )
                continue
            subdirs = []
            for child in sorted(children, key=lambda p: p.name):
                rel = child.relative_to(root).as_posix()
                if protected(child.name) or matches(rel, settings.exclude) or child == output:
                    continue
                try:
                    st = child.lstat()
                    if linked(st):
                        diagnostics.append(evidence(rel, "Linked entry skipped"))
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        if not (child / "pyvenv.cfg").is_file():
                            subdirs.append(child)
                        continue
                    kind = file_kind(child)
                    if (
                        not kind
                        or not matches(rel, settings.include)
                        or not stat.S_ISREG(st.st_mode)
                    ):
                        continue
                    if len(files) >= limits.max_files:
                        diagnostics.append(evidence(".", "File count limit reached"))
                        halted = True
                        break
                    files.append(FileEntry(path=redact(rel), kind=kind))
                    if kind in {"documentation", "container"} or child.name == "ragguard.yaml":
                        continue
                    if st.st_size > limits.max_file_bytes:
                        diagnostics.append(evidence(rel, "File size limit reached"))
                        continue
                    if total + st.st_size > limits.max_total_bytes:
                        diagnostics.append(evidence(rel, "Total byte limit reached"))
                        halted = True
                        break
                    if child.resolve(strict=True) != child:
                        diagnostics.append(evidence(rel, "Path changed during discovery"))
                        continue
                    with child.open("rb") as stream:
                        current = os.fstat(stream.fileno())
                        if not os.path.samestat(st, current) or not stat.S_ISREG(current.st_mode):
                            diagnostics.append(evidence(rel, "File changed during discovery"))
                            continue
                        capacity = min(limits.max_file_bytes, limits.max_total_bytes - total)
                        data = stream.read(min(st.st_size, capacity) + 1)
                    total += len(data)
                    if len(data) != st.st_size or b"\0" in data:
                        diagnostics.append(evidence(rel, "Binary or changed file skipped"))
                        continue
                    if manifest is not None and child.relative_to(root) == manifest:
                        try:
                            declared = PipelineDeclaration.model_validate_json(data)
                            stages, flows = declared.inventory(rel, limits.max_nodes)
                        except ValueError:
                            raise ConfigurationError(
                                "Invalid architecture file. Check stage IDs, roles, settings and content flow references against the pipeline schema."
                            ) from None
                        components.extend(stages)
                        edges.extend(flows)
                        read_manifest = True
                    elif kind == "python":
                        tree = parse_python(data, limits.max_nodes)
                        analyzer = SourceAnalyzer(rel, settings.role_bindings)
                        analyzer.visit(tree)
                        if self.observer is not None:
                            self.observer(rel, tree)
                        returned.update(analyzer.returns)
                        imports.update(analyzer.external_calls)
                        components.extend(analyzer.components)
                        edges.extend(analyzer.edges)
                        observations.extend(analyzer.observations)
                        secrets.extend(analyzer.secret_references)
                        tech.extend(analyzer.tech)
                        env.update(analyzer.env)
                    else:
                        t, c, refs, secret_refs = metadata(
                            rel,
                            data.decode("utf-8-sig"),
                            kind == "manifest",
                            limits.max_nodes,
                            observer=self.observer,
                        )
                        tech.extend(t)
                        components.extend(c)
                        env.update(refs)
                        secrets.extend(secret_refs)
                    files[-1] = files[-1].model_copy(update={"analyzed": True})
                except ConfigurationError:
                    raise
                except (
                    tokenize.TokenError,
                    ValueError,
                    TypeError,
                    SyntaxError,
                    RecursionError,
                    OverflowError,
                    OSError,
                    yaml.YAMLError,
                    configparser.Error,
                ) as exc:
                    diagnostics.append(
                        evidence(
                            rel,
                            f"File analysis incomplete ({type(exc).__name__})",
                            exc.lineno if isinstance(exc, SyntaxError) else None,
                        )
                    )
            pending.extend(reversed(subdirs))
        if manifest is not None and not read_manifest:
            raise ConfigurationError(
                "The architecture file was missing, excluded or outside the scan limits."
            )
        resolved_edges = []
        for edge in edges:
            if edge.source in imports:
                symbol, call_site = imports[edge.source]
                if symbol not in returned:
                    continue
                edge = edge.model_copy(update={"source": returned[symbol], "via": call_site})
            resolved_edges.append(edge)
        edges = list(
            {
                (e.source, e.target, e.relation, e.content_input, e.via): e for e in resolved_edges
            }.values()
        )
        grounding = assess_grounding(components, edges)
        graph = ArchitectureGraph(components=components, relationships=edges, grounding=grounding)
        traced = set(grounding.traced_generators)
        for component in components:
            if component.id in traced and component.detection == "inferred":
                tech.append(
                    Technology(
                        name="Custom Python RAG",
                        confidence="medium",
                        detection="inferred",
                        evidence=evidence(
                            component.evidence.file,
                            "Retrieved content reaches a generation input",
                            component.evidence.line,
                        ),
                    )
                )
        inv = ProjectInventory(
            files=files,
            technologies=tech,
            environment_references=sorted(env),
            secret_references=secrets,
            diagnostics=diagnostics,
        )
        return Snapshot(inventory=inv, architecture=graph, observations=observations)
