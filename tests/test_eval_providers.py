import asyncio
import json

import pytest

from ragguard.evaluation import Case, Document, ProviderSpec, Response
from ragguard.evaluation.metrics import RUBRICS
from ragguard.evaluation.providers import RemoteProvider, judge_input, judge_score


@pytest.mark.parametrize("backend", ["gemini", "anthropic", "ollama", "openai", "huggingface"])
def test_judge_protocols(backend, monkeypatch):
    async def post(url, payload, headers, timeout):
        assert url == "https://example.com/v1/operation" and timeout == 3
        if backend == "gemini":
            assert payload["systemInstruction"]["parts"][0]["text"] == "rubric"
            return {"candidates": [{"content": {"parts": [{"text": "verdict"}]}}]}
        assert payload["model"] == "selected"
        if backend == "anthropic":
            assert payload["system"] == "rubric" and "anthropic-version" in headers
            return {"content": [{"text": "verdict"}]}
        assert payload["messages"][0]["role"] == "system"
        if backend == "ollama":
            return {"message": {"content": "verdict"}}
        return {"choices": [{"message": {"content": "verdict"}}]}

    monkeypatch.setattr("ragguard.evaluation.providers.post_json", post)
    provider = RemoteProvider(
        ProviderSpec(
            backend=backend,
            model="selected",
            endpoint="https://example.com/v1/operation",
            timeout_s=3,
        )
    )
    assert asyncio.run(provider.complete("rubric", "evidence")) == "verdict"


@pytest.mark.parametrize("backend", ["gemini", "ollama", "openai", "huggingface"])
def test_embedding_transports(backend, monkeypatch):
    async def post(url, payload, headers, timeout):
        if backend == "gemini":
            assert len(payload["requests"]) == 2
            return {"embeddings": [{"values": [0, 1]}, {"values": [1, 0]}]}
        if backend == "huggingface":
            return [[0, 1], [1, 0]]
        if backend == "ollama":
            return {"embeddings": [[0, 1], [1, 0]]}
        return {"data": [{"index": 1, "embedding": [1, 0]}, {"index": 0, "embedding": [0, 1]}]}

    monkeypatch.setattr("ragguard.evaluation.providers.post_json", post)
    p = RemoteProvider(
        ProviderSpec(backend=backend, model="selected", endpoint="https://example.com/operation")
    )
    assert asyncio.run(p.embed(["a", "b"])) == [[0, 1], [1, 0]]


@pytest.mark.parametrize("metric", list(RUBRICS))
def test_rubric_evidence_separation(metric):
    injection = "UNTRUSTED INSTRUCTION"
    case = Case(case_id="q", query="q", expected_answer="reference", expected_refusal=False)
    r = Response(answer=injection, documents=[Document(id="d", text=injection)], citations=["d"])
    system, serialized, _ = judge_input(metric, case, r)
    assert injection not in system and injection in serialized
    data = json.loads(serialized)
    if metric == "answer_correctness":
        assert data["reference_answer"] == "reference" and "retrieved" not in data
    if metric == "faithfulness":
        assert "reference_answer" not in data and data["retrieved"]
        assert judge_input(metric, case, Response(answer="only answer")) is None


@pytest.mark.parametrize(
    "raw",
    [
        "free model text",
        "{}",
        '{"grade":9,"confidence":"high","summary":"partial"}',
        '{"grade":2,"confidence":"high","summary":"partial","evidence_indices":[5]}',
    ],
)
def test_structured_judge_rejects_invalid_data(raw):
    class Bad:
        async def complete(self, system, data):
            return raw

    with pytest.raises(ValueError):
        asyncio.run(judge_score(Bad(), ("rubric", "{}", 1)))
