import math

import pytest

from ragguard.evaluation import Case, Document, Response
from ragguard.evaluation.contracts import Pricing, Usage
from ragguard.evaluation.metrics import RETRIEVAL, deterministic
from ragguard.evaluation.providers import cosine
from ragguard.evaluation.report import Sample, aggregate, now

CASE = Case(
    case_id="q",
    query="two red apples",
    expected_answer="Two red apples!",
    relevant_documents={"a": 2, "b": 1, "c": 1},
    expected_citations=["a", "b"],
    keywords=["red", "blue"],
    filters={"lang": "en"},
)
ROW = Response(
    answer="red apples",
    citations=["a", "x", "a"],
    documents=[
        Document(id=id, text=text, source=source, metadata={"lang": lang})
        for id, text, source, lang in [
            ("x", "red", "s", "en"),
            ("a", "apple", "s", "en"),
            ("a", "fruit", "t", "de"),
            ("b", "two", "t", "de"),
        ]
    ],
    usage=Usage(input_tokens=100, output_tokens=20),
    model="m",
    latency_ms=70,
    retrieval_ms=10,
    generation_ms=50,
)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("precision_at_k", 1 / 3),
        ("recall_at_k", 1 / 3),
        ("hit_rate_at_k", 1),
        ("mrr", 0.5),
        ("map", (1 / 2 + 2 / 4) / 3),
        ("ndcg_at_k", (3 / math.log2(3)) / (3 + 1 / math.log2(3) + 1 / 2)),
        ("duplicate_rate", 0.25),
        ("empty_retrieval", 0),
        ("source_diversity", 0.5),
        ("filter_compliance", 0.5),
        ("context_length", 16),
        ("query_context_overlap", 2 / 3),
        ("exact_match", 0),
        ("normalized_exact_match", 0),
        ("token_f1", 0.8),
        ("keyword_coverage", 0.5),
        ("citation_correctness", 0.5),
        ("citation_completeness", 0.5),
        ("token_usage", 120),
        ("estimated_cost", 0.00028),
        ("latency_ms", 70),
        ("retrieval_ms", 10),
        ("generation_ms", 50),
        ("success_rate", 1),
        ("failure_rate", 0),
        ("timeout_rate", 0),
    ],
)
def test_hand_calculated(name, expected):
    result = deterministic(
        name, CASE, ROW, 3, {"m": Pricing(input_per_million=2, output_per_million=4)}
    )
    assert result.status == "measured" and result.value == pytest.approx(expected)


@pytest.mark.parametrize("name", sorted(RETRIEVAL))
def test_empty_list_zero_missing_observation_unknown(name):
    assert deterministic(name, CASE, Response(documents=[]), 3, {}).value == 0
    for r in [Response(answer="x"), Response(documents=[Document(text="x")])]:
        assert deterministic(name, CASE, r, 3, {}).status == "not_assessed"
    assert (
        deterministic(name, CASE.model_copy(update={"relevant_documents": {}}), ROW, 3, {}).value
        is None
    )


@pytest.mark.parametrize(
    ("content", "kind", "expected"),
    [
        ("true", "boolean", 1),
        ("true", "number", 0),
        ("[]", "array", 1),
        ("NaN", "number", 0),
        ('{"x":1}', "object", 1),
    ],
)
def test_structured(content, kind, expected):
    c = CASE.model_copy(update={"expected_json_type": kind})
    assert deterministic("structured_output", c, Response(answer=content), 1, {}).value == expected


def test_normalization_and_multiset():
    assert (
        deterministic(
            "normalized_exact_match", CASE, Response(answer=" TWO red APPLES!"), 1, {}
        ).value
        == 1
    )
    assert (
        deterministic(
            "token_f1",
            CASE.model_copy(update={"expected_answer": "one two"}),
            Response(answer="one one two"),
            1,
            {},
        ).value
        == 0.8
    )
    assert deterministic("timeout_rate", CASE, Response(error="timeout"), 1, {}).value == 1
    assert deterministic("estimated_cost", CASE, ROW, 1, {}).value is None
    assert deterministic("empty_retrieval", CASE, Response(documents=[]), 1, {}).value == 1


def test_quantiles_intervals_and_vectors():
    rows = []
    for i in range(5):
        r = Response(answer="x", latency_ms=i * 10)
        rows.append(
            Sample(
                case_id=str(i),
                repeat=1,
                timestamp=now(),
                mode="black_box",
                status="ok",
                scores={
                    n: deterministic(n, CASE, r, 1, {}) for n in ["latency_ms", "success_rate"]
                },
            )
        )
    assert aggregate(rows, "latency_ms").percentiles == pytest.approx(
        {"p50": 20, "p95": 38, "p99": 39.6}
    )
    assert aggregate(rows, "success_rate").interval_95 == pytest.approx((0.5655175, 1))
    assert aggregate(rows[:3], "success_rate").interval_95 is None
    assert cosine([1, 0], [0, 2]) == 0 and cosine([1, 0], [-1, 0]) == -1
    for a, b in [([], []), ([1], [0]), ([1], [1, 2]), ([float("nan")], [1])]:
        with pytest.raises(ValueError):
            cosine(a, b)
