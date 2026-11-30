"""Compact terminal presentation of an existing assessment."""

from collections import defaultdict
from types import MappingProxyType

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .catalog import FRAMEWORKS, MODEL_PROVIDERS, VECTOR_DATABASES, technologies
from .models import AssessmentRun, Finding, Kind, Severity

# A framework import can identify a wrapper even when the provider SDK is absent.
_WRAPPERS = MappingProxyType(
    {
        "HuggingFaceEmbeddings": "Hugging Face",
        "HuggingFaceEmbedding": "Hugging Face",
        "SentenceTransformer": "Hugging Face",
        "HuggingFacePipeline": "Hugging Face",
        "ChatGoogleGenerativeAI": "Gemini",
        "ChatOpenAI": "OpenAI-compatible",
        "AzureChatOpenAI": "OpenAI-compatible",
        "OpenAIEmbedding": "OpenAI-compatible",
        "OpenAIEmbeddings": "OpenAI-compatible",
        "ChatAnthropic": "Anthropic",
        "OllamaEmbeddings": "Ollama",
        "ChatOllama": "Ollama",
    }
)


def technology_names(run: AssessmentRun, category: frozenset[str]) -> str:
    detected: dict[str, bool] = {}
    for tech in run.inventory.technologies:
        if tech.name in category:
            detected[tech.name] = detected.get(tech.name, False) or tech.detection == "confirmed"
    for component in run.architecture.components:
        if component.kind == "vector_store" and category == VECTOR_DATABASES:
            for name in category.intersection(technologies(component.name)):
                detected[name] = detected.get(name, False) or component.detection == "confirmed"
    labels = []
    for name, confirmed in sorted(detected.items()):
        label = "ChromaDB" if name == "Chroma" else name
        labels.append(label if confirmed else f"{label} (inferred)")
    return ", ".join(labels) or "Unknown"


def model_names(run: AssessmentRun, role: Kind) -> str:
    families: dict[str, set[str]] = defaultdict(set)
    for component in run.architecture.components:
        if component.kind != role:
            continue
        providers = MODEL_PROVIDERS.intersection(technologies(component.name))
        provider = component.properties.get("provider") or _WRAPPERS.get(
            component.name.rsplit(".", 1)[-1]
        )
        family = (
            provider
            if isinstance(provider, str) and provider in MODEL_PROVIDERS
            else ", ".join(sorted(providers))
        )
        model = component.properties.get("model")
        if role == "embedding":
            model = component.properties.get("embedding_model") or model
        if isinstance(model, str) and model and model != "[REDACTED]":
            families[family].add(model)
        elif family:
            families.setdefault(family, set())
    labels = []
    for family, models in sorted(families.items()):
        names = ", ".join(sorted(models))
        labels.append(f"{family} ({names})" if family and names else family or names)
    return ", ".join(labels) or "Unknown"


def headline(finding: Finding) -> str:
    if finding.rule_id == "RG001":
        return "Missing model timeout configuration"
    if finding.rule_id == "RG005":
        return (
            "No explicit retrieval bound detected"
            if finding.classification == "manual_review"
            else "Retrieval count outside configured range"
        )
    if finding.rule_id == "RG010":
        return "Source attribution not detected"
    return finding.title


def render_scan(run: AssessmentRun) -> None:
    console = Console(highlight=False, markup=False)
    console.print("Project analysis", style="bold")
    metrics = Table.grid(padding=(0, 3))
    for label in ("Files scanned", "Components", "Findings"):
        metrics.add_column(header=label)
    metrics.show_header = True
    metrics.add_row(
        str(sum(f.analyzed for f in run.inventory.files)),
        str(len(run.architecture.components)),
        str(run.summary.finding_count),
        style="bold cyan",
    )
    console.print(metrics)
    console.print()
    stack = Table.grid(padding=(0, 2))
    stack.add_column(style="bold")
    for label, value in (
        ("Framework", technology_names(run, FRAMEWORKS)),
        ("Vector database", technology_names(run, VECTOR_DATABASES)),
        ("Embedding model", model_names(run, "embedding")),
        ("Generation model", model_names(run, "generation")),
    ):
        stack.add_row(label, Text(value))
    console.print(stack)

    groups: dict[tuple[str, Severity, bool], list[Finding]] = defaultdict(list)
    seen = set()
    for result in run.results:
        for f in result.findings:
            if f.fingerprint not in seen:
                groups[f.rule_id, f.severity, f.classification == "manual_review"].append(f)
                seen.add(f.fingerprint)
    console.print()
    console.print("Findings", style="bold")
    findings = Table.grid(padding=(0, 2))
    for (rule, severity, review), sites in sorted(
        groups.items(), key=lambda g: (-list(Severity).index(g[0][1]), g[0][0], g[0][2])
    ):
        first = sites[0]
        ev = first.evidence
        location = f"{ev.file}:{ev.line}" if ev.line is not None else ev.file
        if len(sites) > 1:
            location += f" (+{len(sites) - 1} more)"
        label = "Review" if review else severity.value.title()
        style = (
            "cyan"
            if review
            else {"low": "green", "medium": "yellow", "high": "red", "critical": "bold red"}[
                severity
            ]
        )
        findings.add_row(
            Text(label, style=style),
            Text(headline(first)),
            Text(f"{rule}  {location}", style="dim"),
        )
    if groups:
        console.print(findings)
    else:
        console.print("No findings reported.")
    console.print()
    coverage = "incomplete" if run.summary.incomplete else "complete"
    console.print(
        f"Retrieval-to-generation wiring: {run.architecture.grounding.status}   Coverage: {coverage}"
    )
    for d in run.inventory.diagnostics:
        console.print(Text(f"{d.file}  {d.signal}"))
    for r in run.results:
        if r.status == "error":
            console.print(f"Rule error: {r.rule_id}")
