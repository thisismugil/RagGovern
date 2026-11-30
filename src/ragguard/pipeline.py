"""Portable role declarations and reachability of retrieved content."""

from collections import defaultdict, deque
from typing import Annotated, Literal

from pydantic import Field

from .analysis import Scalar, safe_value
from .catalog import PROPERTIES
from .evidence import digest, evidence, identifier
from .models import Grounding, Kind, Model, RAGComponent, Relationship

NodeID = Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,95}$")]


class Stage(Model):
    id: NodeID
    role: Kind
    settings: dict[str, Scalar] = Field(default_factory=dict)


class ContentFlow(Model):
    source: NodeID
    target: NodeID


class PipelineDeclaration(Model):
    version: Literal[1]
    stages: list[Stage] = Field(min_length=1)
    content_flows: list[ContentFlow]

    def inventory(self, file: str, limit: int) -> tuple[list[RAGComponent], list[Relationship]]:
        if (
            len(self.stages) + len(self.content_flows) + sum(len(s.settings) for s in self.stages)
            > limit
        ):
            raise ValueError("Architecture exceeds node limit")
        ids = {s.id: "n" + digest(file, "declared", s.id)[:24] for s in self.stages}
        if len(ids) != len(self.stages):
            raise ValueError("Duplicate stage ID")
        components = []
        for stage in self.stages:
            properties: dict[str, Scalar] = {}
            for key, value in stage.settings.items():
                if key not in PROPERTIES:
                    raise ValueError("Unknown architecture setting")
                prop = PROPERTIES[key]
                known, safe = safe_value(prop, value)
                if not known or prop in properties:
                    raise ValueError("Invalid or duplicate architecture setting")
                properties[prop] = safe
            components.append(
                RAGComponent(
                    id=ids[stage.id],
                    name=identifier(stage.id),
                    kind=stage.role,
                    usage="declared",
                    scope="<configuration>",
                    confidence="medium",
                    detection="inferred",
                    evidence=evidence(file, "Declared stage " + identifier(stage.id)),
                    properties=properties,
                    configured=sorted(properties),
                )
            )
        edges = []
        for flow in self.content_flows:
            if flow.source not in ids or flow.target not in ids:
                raise ValueError("Unknown stage ID in content flow")
            edges.append(
                Relationship(
                    source=ids[flow.source],
                    target=ids[flow.target],
                    evidence=evidence(file, "Owner-declared content flow"),
                    relation="configuration",
                    content_input=True,
                )
            )
        return components, edges


def assess_grounding(components: list[RAGComponent], edges: list[Relationship]) -> Grounding:
    by_id = {c.id: c for c in components}
    sources = [c.id for c in components if c.kind == "retriever" and c.usage != "setup"]
    parents: dict[str, str | None] = dict.fromkeys(sources)
    children: dict[str, list[str]] = defaultdict(list)
    for edge in edges:
        if edge.content_input:
            children[edge.source].append(edge.target)
    pending = deque(sources)
    traced: list[str] = []
    declared: list[str] = []
    while pending:
        source = pending.popleft()
        for target in children.get(source, ()):
            if target in parents:
                continue
            component = by_id[target]
            if component.usage == "setup":
                continue
            parents[target] = source
            if component.kind == "generation":
                (declared if component.usage == "declared" else traced).append(target)
            elif component.kind in {
                "prompt",
                "context",
                "reranker",
                "metadata_filter",
                "preprocessing",
            }:
                pending.append(target)
    path = []
    if traced or declared:
        cursor: str | None = (traced or declared)[0]
        while cursor is not None:
            path.append(cursor)
            cursor = parents[cursor]
    partial = any(
        c.kind in {"generation", "retriever", "vector_store", "embedding", "context", "prompt"}
        for c in components
    )
    return Grounding(
        status="traced"
        if traced
        else "declared"
        if declared
        else "partial"
        if partial
        else "not_observed",
        traced_generators=traced,
        declared_generators=declared,
        example_path=path[::-1],
    )
