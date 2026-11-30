"""Metric definitions and deterministic per-observation calculations."""

import json
import re
import unicodedata
from collections import Counter
from math import log2
from types import MappingProxyType
from typing import Literal, Self

from pydantic import model_validator

from ragguard.models import Confidence, Model

from .contracts import Case, Document, Pricing, Response


class Definition(Model):
    name: str
    method: Literal["deterministic", "proxy", "judge", "embedding", "repeat"]
    unit: str
    lower_better: bool = False
    description: str
    limitation: str
    version: str = "1"


class Score(Model):
    status: Literal["measured", "not_assessed", "error", "skipped"]
    value: float | None = None
    confidence: Confidence | None = None
    reason: str
    evidence_indices: tuple[int, ...] = ()

    @model_validator(mode="after")
    def measurement(self) -> Self:
        if (self.status == "measured") != (self.value is not None):
            raise ValueError("measured status requires a score and other statuses omit it")
        return self


def missing(reason: str) -> Score:
    return Score(status="not_assessed", reason=reason)


def measured(value: float, reason: str, confidence: Confidence = "high") -> Score:
    return Score(status="measured", value=value, reason=reason, confidence=confidence)


def definitions() -> dict[str, Definition]:
    defs = {}

    def add(
        name: str,
        desc: str,
        unit: str = "score",
        method: Literal["deterministic", "proxy", "judge", "embedding", "repeat"] = "deterministic",
        lower: bool = False,
    ) -> None:
        defs[name] = Definition(
            name=name,
            method=method,
            description=desc,
            unit=unit,
            lower_better=lower,
            limitation={
                "judge": "Ordinal model judgment is sensitive to evidence quality, rubric and evaluator bias.",
                "embedding": "Vector similarity depends on the configured embedding model and can miss factual errors.",
                "proxy": "Indirect signal whose relationship to relevance depends on the corpus.",
                "repeat": "Normalized text agreement can miss semantically equivalent paraphrases.",
                "deterministic": "Applies to supplied observations and labels with the stated calculation.",
            }[method],
        )

    add("precision_at_k", "Distinct relevant hits in the first K slots divided by K.")
    add(
        "recall_at_k",
        "Distinct relevant hits in the first K slots divided by all labeled positives.",
    )
    add("hit_rate_at_k", "One if the top K contains any positive label.")
    add("mrr", "Reciprocal rank of the first positive in the full returned list.")
    add(
        "map",
        "Sum of precisions at first occurrences of positives divided by the total positive labels.",
    )
    add("ndcg_at_k", "Discounted graded gain at K divided by ideal gain at K.")
    add(
        "duplicate_rate",
        "Fraction of returned slots that repeat an earlier document ID.",
        lower=True,
    )
    add("empty_retrieval", "One for an observed empty result list.", lower=True)
    add(
        "source_diversity",
        "Distinct source references divided by returned document count.",
        method="proxy",
    )
    add(
        "filter_compliance",
        "Fraction of returned documents satisfying every requested metadata filter.",
    )
    add("context_length", "Sum of retrieved text lengths in Unicode characters.", "characters")
    add(
        "query_context_overlap",
        "Fraction of unique query tokens also in retrieved text.",
        "score",
        "proxy",
    )
    add("exact_match", "Literal answer equality against the reference.")
    add(
        "normalized_exact_match",
        "Answer equality after Unicode normalization, case folding and tokenization.",
    )
    add("token_f1", "Multiset token F1 against the reference; lexical agreement only.")
    add("structured_output", "Whether the answer is valid JSON of the expected top-level type.")
    add(
        "keyword_coverage",
        "Fraction of expected keyword phrases present as complete normalized token sequences.",
    )
    add(
        "citation_correctness",
        "Fraction of distinct cited IDs among expected citation IDs; identity matching only.",
    )
    add("citation_completeness", "Fraction of expected citation IDs included in the response.")
    add(
        "semantic_similarity",
        "Cosine similarity between answer and reference embeddings.",
        "cosine",
        "embedding",
    )
    for name, desc in RUBRICS.items():
        add(name, desc, "score", "judge", name == "unsupported_claims")
    for name in ("latency_ms", "retrieval_ms", "generation_ms"):
        add(name, "Observed duration in milliseconds.", "ms", lower=True)
    add("token_usage", "Input plus output tokens when both counts are known.", "tokens", lower=True)
    add(
        "estimated_cost",
        "Target token usage multiplied by explicit per-model prices.",
        "USD",
        lower=True,
    )
    add("success_rate", "One for a completed adapter response, zero for an adapter error.")
    add(
        "failure_rate",
        "One for an observed adapter error, zero for a completed response.",
        lower=True,
    )
    add("timeout_rate", "One for an observed adapter timeout.", lower=True)
    add(
        "consistency",
        "Fraction of repeat pairs with identical normalized answers.",
        "score",
        "repeat",
    )
    return defs


RUBRICS = MappingProxyType(
    {
        "answer_correctness": "How well does the answer agree factually with the expected answer? Use the reference as the standard.",
        "answer_relevance": "How directly does the answer address the query?",
        "answer_completeness": "How fully does the answer cover the required reference points and custom criteria?",
        "faithfulness": "How consistently are the answer's factual claims supported by the supplied retrieved texts? Ignore external truth.",
        "groundedness": "How well can the substantive answer be justified with specific evidence in the retrieved texts?",
        "context_utilization": "How effectively does the answer use relevant information in the retrieved texts?",
        "unsupported_claims": "Estimate the fraction of factual claims lacking support in the retrieved texts. Higher means more unsupported claims.",
        "refusal_appropriateness": "Does the response's decision to answer or abstain match the expected refusal label?",
        "citation_support": "How well do the cited retrieved passages support the claims attributed to them?",
        "semantic_retrieval_relevance": "How relevant are the retrieved texts to the query? This is a qualitative proxy without relevance labels.",
    }
)
METRICS = MappingProxyType(definitions())
RETRIEVAL = frozenset({"precision_at_k", "recall_at_k", "hit_rate_at_k", "mrr", "map", "ndcg_at_k"})


def tokens(text: str) -> list[str]:
    return re.findall(r"\w+", unicodedata.normalize("NFKC", text).casefold())


def retrieval(name: str, docs: list[Document], labels: dict[str, int], k: int) -> Score:
    positives = sum(v > 0 for v in labels.values())
    if not positives:
        return missing("Positive relevance labels are required.")
    seen: set[str] = set()
    ranks = []
    gain = 0.0
    for rank, d in enumerate(docs, 1):
        if d.id is None:
            return missing("Some returned document IDs are unavailable.")
        grade = labels.get(d.id, 0)
        if grade > 0 and d.id not in seen:
            ranks.append(rank)
            if rank <= k:
                gain += (2**grade - 1) / log2(rank + 1)
        seen.add(d.id)
    hits = sum(r <= k for r in ranks)
    ideal = sum(
        (2**v - 1) / log2(i + 2) for i, v in enumerate(sorted(labels.values(), reverse=True)[:k])
    )
    values = {
        "precision_at_k": hits / k,
        "recall_at_k": hits / positives,
        "hit_rate_at_k": float(bool(hits)),
        "mrr": 1 / ranks[0] if ranks else 0.0,
        "map": sum(i / r for i, r in enumerate(ranks, 1)) / positives,
        "ndcg_at_k": gain / ideal,
    }
    return measured(
        values[name], f"{hits} distinct hits in the first {k} slots; {positives} labeled positives."
    )


def deterministic(name: str, case: Case, r: Response, k: int, pricing: dict[str, Pricing]) -> Score:
    if name in {"success_rate", "failure_rate", "timeout_rate"}:
        event = {
            "success_rate": r.error is None,
            "failure_rate": r.error is not None,
            "timeout_rate": r.error == "timeout",
        }[name]
        return measured(float(event), "Adapter result status.")
    if name in {"latency_ms", "retrieval_ms", "generation_ms"}:
        duration = getattr(r, name)
        return (
            missing("No timing observation.")
            if duration is None
            else measured(duration, "Observed duration.")
        )
    if r.error:
        return missing("Adapter execution failed.")
    if name in RETRIEVAL:
        if r.documents is None or case.relevant_documents is None:
            return missing("Ranked documents and relevance labels required.")
        return retrieval(name, r.documents, case.relevant_documents, k)
    if name in {"token_usage", "estimated_cost"}:
        if not r.usage or r.usage.input_tokens is None or r.usage.output_tokens is None:
            return missing("Input and output token counts required.")
        n, m = r.usage.input_tokens, r.usage.output_tokens
        if name == "token_usage":
            return measured(n + m, "Reported input and output token counts.")
        price = pricing.get(r.model or "")
        return (
            measured(
                (n * price.input_per_million + m * price.output_per_million) / 1e6,
                "Estimated using supplied model prices.",
            )
            if price
            else missing("No pricing for the reported model.")
        )
    if name in {
        "duplicate_rate",
        "empty_retrieval",
        "source_diversity",
        "context_length",
        "filter_compliance",
        "query_context_overlap",
    }:
        docs = r.documents
        if docs is None:
            return missing("Adapter did not expose retrieval.")
        if name == "empty_retrieval":
            return measured(float(not docs), "Observed document count.")
        if name == "context_length":
            if any(d.text is None for d in docs):
                return missing("Some document texts are unavailable.")
            return measured(sum(len(d.text or "") for d in docs), "Retrieved character count.")
        if not docs:
            return missing("Requires at least one retrieved document.")
        if name == "duplicate_rate":
            if any(d.id is None for d in docs):
                return missing("Some document IDs are unavailable.")
            return measured(1 - len({d.id for d in docs}) / len(docs), "Repeated ID slots.")
        if name == "filter_compliance":
            if not case.filters or any(key not in d.metadata for key in case.filters for d in docs):
                return missing("Requested filters and returned filter fields required.")
            return measured(
                sum(all(d.metadata[key] == v for key, v in case.filters.items()) for d in docs)
                / len(docs),
                "Exact metadata equality.",
            )
        if name == "source_diversity":
            if any(d.source is None for d in docs):
                return missing("Source references unavailable.")
            return measured(
                len({d.source for d in docs}) / len(docs), "Source diversity proxy.", "medium"
            )
        q = set(tokens(case.query))
        if not q or any(d.text is None for d in docs):
            return missing("Query tokens and all retrieved texts required.")
        context = set(tokens(" ".join(d.text or "" for d in docs)))
        return measured(len(q & context) / len(q), "Lexical relevance proxy.", "low")
    if name.startswith("citation_"):
        if r.citations is None or case.expected_citations is None:
            return missing("Actual and expected citation IDs required.")
        predicted, expected = set(r.citations), set(case.expected_citations)
        denominator = len(predicted if name == "citation_correctness" else expected)
        if not denominator:
            return missing("Citation denominator is empty.")
        return measured(len(predicted & expected) / denominator, "Exact source ID agreement.")
    if r.answer is None:
        return missing("No generated answer.")
    if name == "structured_output":
        if case.expected_json_type is None:
            return missing("No expected JSON type.")
        try:
            obj = json.loads(r.answer, parse_constant=reject_constant)
            actual = {
                dict: "object",
                list: "array",
                str: "string",
                int: "number",
                float: "number",
                type(None): "null",
                bool: "boolean",
            }[type(obj)]
        except (ValueError, RecursionError):
            actual = "invalid"
        return measured(float(actual == case.expected_json_type), "JSON syntax and top-level type.")
    if name == "keyword_coverage":
        if not case.keywords:
            return missing("No keyword constraints.")
        content = " " + " ".join(tokens(r.answer)) + " "
        return measured(
            sum(" " + " ".join(tokens(w)) + " " in content for w in case.keywords)
            / len(case.keywords),
            "Required phrase coverage.",
        )
    if case.expected_answer is None:
        return missing("No expected answer.")
    actual_tokens, ref = tokens(r.answer), tokens(case.expected_answer)
    if name == "exact_match":
        value = float(r.answer == case.expected_answer)
    elif name == "normalized_exact_match":
        value = float(actual_tokens == ref)
    elif name == "token_f1":
        denom = len(actual_tokens) + len(ref)
        value = 2 * sum((Counter(actual_tokens) & Counter(ref)).values()) / denom if denom else 1.0
    else:
        raise ValueError("Unknown deterministic metric")
    return measured(value, "Reference-answer text comparison.")


def reject_constant(_: str) -> None:
    raise ValueError("Non-finite JSON number")
