"""Normalized runtime data and versioned evaluation policy."""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, JsonValue, model_validator

from ragguard.models import Model

Id = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$")]
Text = Annotated[str, Field(min_length=1, max_length=1_000_000)]
Nonnegative = Annotated[float, Field(ge=0)]
Count = Annotated[int, Field(ge=0)]
Grade = Annotated[int, Field(ge=0, le=30)]
Split = Literal["development", "held_out"]
Origin = Literal["golden", "imported", "historical", "synthetic"]
Backend = Literal["openai", "gemini", "anthropic", "huggingface", "ollama", "mock"]


class Request(Model):
    case_id: Id
    query: Text
    filters: dict[str, str] = Field(default_factory=dict)


class Document(Model):
    id: Text | None = None
    text: str | None = None
    source: str | None = None
    score: float | None = None
    metadata: dict[str, JsonValue] = Field(default_factory=dict)


class Usage(Model):
    input_tokens: Count | None = None
    output_tokens: Count | None = None


class Response(Model):
    answer: str | None = None
    documents: list[Document] | None = None
    citations: list[str] | None = None
    model: str | None = None
    model_metadata: dict[str, JsonValue] = Field(default_factory=dict)
    usage: Usage | None = None
    latency_ms: Nonnegative | None = None
    retrieval_ms: Nonnegative | None = None
    generation_ms: Nonnegative | None = None
    stages: dict[str, Nonnegative] = Field(default_factory=dict)
    error: Literal["timeout", "application_error", "unavailable"] | None = None

    @model_validator(mode="after")
    def observed(self) -> Self:
        if self.answer is None and self.documents is None and self.error is None:
            raise ValueError("expected an answer, retrieval result or error")
        return self


class Case(Request):
    expected_answer: str | None = None
    relevant_documents: dict[str, Grade] | None = None
    reference_contexts: list[Text] | None = None
    expected_citations: list[Text] | None = None
    categories: list[str] = Field(default_factory=list)
    metadata: dict[str, JsonValue] = Field(default_factory=dict)
    keywords: list[Text] = Field(default_factory=list)
    criteria: list[Text] = Field(default_factory=list)
    expected_refusal: bool | None = None
    expected_json_type: Literal["object", "array", "string", "number", "boolean", "null"] | None = (
        None
    )
    source_ids: list[Text] = Field(default_factory=list)


class Dataset(Model):
    version: Literal[1]
    dataset_version: Text
    split: Split
    origin: Origin
    reviewed: bool = False
    generation: dict[str, JsonValue] = Field(default_factory=dict)
    cases: list[Case] = Field(min_length=1, max_length=50000)

    @model_validator(mode="after")
    def unique_ids(self) -> Self:
        if len({c.case_id for c in self.cases}) != len(self.cases):
            raise ValueError("duplicate case_id")
        if self.origin == "synthetic" and any(not c.source_ids for c in self.cases):
            raise ValueError("synthetic cases require source_ids")
        return self


class AdapterSpec(Model):
    kind: Literal["trace", "python", "langchain", "llamaindex", "http", "registered"]
    target: str
    revision: str = "1"
    api_key_env: str | None = None
    input_key: str = "input"


class ProviderSpec(Model):
    backend: Backend
    model: Text
    endpoint: str | None = None
    api_key_env: str | None = None
    temperature: float = Field(default=0, ge=0, le=2)
    max_tokens: int = Field(default=512, ge=1, le=32768)
    timeout_s: float = Field(default=20, gt=0, le=300)
    retries: int = Field(default=1, ge=0, le=3)
    revision: str = "1"

    @model_validator(mode="after")
    def configured(self) -> Self:
        if self.backend != "mock" and not self.endpoint:
            raise ValueError("live provider requires an endpoint")
        return self


class Budget(Model):
    concurrency: int = Field(default=1, ge=1, le=32)
    requests_per_second: float = Field(default=2, gt=0, le=100)
    max_requests: int = Field(default=100, ge=1, le=100000)
    timeout_s: float = Field(default=20, gt=0, le=300)
    time_budget_s: float = Field(default=300, gt=0, le=86400)
    retries: int = Field(default=0, ge=0, le=3)
    max_cost_usd: Nonnegative | None = None
    per_request_ceiling_usd: Annotated[float, Field(gt=0)] | None = None

    @model_validator(mode="after")
    def require_reservation(self) -> Self:
        if self.max_cost_usd is not None and self.per_request_ceiling_usd is None:
            raise ValueError("cost limit requires a per-request cost ceiling")
        return self


class Pricing(Model):
    input_per_million: Nonnegative
    output_per_million: Nonnegative


class Retention(Model):
    """Additional suppression applied to explicitly retained, redacted traces."""

    mask: set[Literal["query", "answer", "documents", "model_metadata", "filters", "citations"]] = (
        Field(default_factory=set)
    )


class Suite(Model):
    version: Literal[1]
    dataset: Path
    adapter: AdapterSpec
    metrics: list[str] = Field(
        default_factory=lambda: [
            "precision_at_k",
            "recall_at_k",
            "token_f1",
            "citation_correctness",
        ],
        min_length=1,
    )
    thresholds: dict[str, float] = Field(default_factory=dict)
    k: int = Field(default=5, ge=1, le=1000)
    repeats: int = Field(default=1, ge=1, le=50)
    seed: int = 0
    category: str | None = None
    split: Split | None = None
    sample: int | None = Field(default=None, ge=1)
    judge: ProviderSpec | None = None
    embedding: ProviderSpec | None = None
    budget: Budget = Field(default_factory=Budget)
    pricing: dict[str, Pricing] = Field(default_factory=dict)
    retention: Retention = Field(default_factory=Retention)
    regression_tolerance: dict[str, Nonnegative] = Field(default_factory=dict)
    minimum_samples: int = Field(default=1, ge=1)

    @model_validator(mode="after")
    def valid_selection(self) -> Self:
        if len(set(self.metrics)) != len(self.metrics) or (
            self.thresholds.keys() | self.regression_tolerance.keys()
        ) - set(self.metrics):
            raise ValueError("thresholds and tolerances require selected, unique metrics")
        return self
