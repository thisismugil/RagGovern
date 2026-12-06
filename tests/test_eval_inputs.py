import asyncio
import csv
import json
from types import SimpleNamespace

import pytest
from conftest import ROOT

from ragguard.evaluation import (
    Dataset,
    Document,
    ProviderSpec,
    Request,
    Response,
    Suite,
    generate_dataset,
    load_dataset,
)
from ragguard.evaluation.adapters import (
    CallableAdapter,
    HTTPAdapter,
    LangChainAdapter,
    LlamaIndexAdapter,
    TraceAdapter,
    endpoint,
    runtime_client,
)
from ragguard.evaluation.contracts import AdapterSpec
from ragguard.evaluation.data import select
from ragguard.exceptions import ConfigurationError

REQUEST = Request(case_id="audit", query="How long are audit events retained?")


@pytest.mark.parametrize("ext", ["jsonl", "csv"])
def test_row_formats(tmp_path, ext, evaluation_dir):
    data = json.loads((evaluation_dir / "golden.json").read_text())
    cases = data.pop("cases")
    rows = [{**data, **c} for c in cases]
    path = tmp_path / ("cases." + ext)
    if ext == "jsonl":
        path.write_text("\n".join(map(json.dumps, rows)))
    else:
        with path.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=rows[0])
            w.writeheader()
            w.writerows(
                [
                    {k: v if isinstance(v, str) else json.dumps(v) for k, v in row.items()}
                    for row in rows
                ]
            )
    ds = load_dataset(path)
    assert ds == load_dataset(evaluation_dir / "golden.json")
    assert select(ds, "support", "development", 2, 42) == select(ds, None, None, 2, 42)
    for category, split in [(None, "held_out"), ("unknown", None)]:
        with pytest.raises(ConfigurationError):
            select(ds, category, split, None, 1)


def test_dataset_errors(tmp_path, evaluation_dir):
    path = tmp_path / "x.json"
    d = json.loads((evaluation_dir / "golden.json").read_text())
    d["cases"].append(d["cases"][0])
    path.write_text(json.dumps(d))
    with pytest.raises(ConfigurationError, match="duplicate"):
        load_dataset(path)
    d["cases"] = [{"case_id": "private-data"}]
    path.write_text(json.dumps(d))
    with pytest.raises(ConfigurationError, match="query") as e:
        load_dataset(path)
    assert "private-data" not in str(e.value)
    assert (
        TraceAdapter(evaluation_dir / "trace.json").dataset("import").cases[0].expected_answer
        is None
    )


def test_adapters_normalize_and_gate(monkeypatch, tmp_path):
    doc = SimpleNamespace(page_content="ctx", metadata={"source": "s"})
    lc = LangChainAdapter(
        SimpleNamespace(invoke=lambda q: {"answer": q["input"], "context": [doc]})
    )
    r = asyncio.run(lc.execute(REQUEST, 1))
    assert r.documents[0].id is None and r.documents[0].text == "ctx"
    node = SimpleNamespace(node_id="n", metadata={"file_name": "s"}, get_content=lambda: "passage")
    llama = LlamaIndexAdapter(
        SimpleNamespace(
            query=lambda q: SimpleNamespace(
                response="a", source_nodes=[SimpleNamespace(node=node, score=0.7)]
            )
        )
    )
    assert asyncio.run(llama.execute(REQUEST, 1)).documents[0].score == 0.7
    assert asyncio.run(CallableAdapter(lambda q: "answer").execute(REQUEST, 1)) == Response(
        answer="answer"
    )
    spec = AdapterSpec(kind="python", target="fn.py:answer")
    (tmp_path / "fn.py").write_text("raise RuntimeError('secret-canary')")
    with pytest.raises(ConfigurationError, match="authorization"):
        runtime_client(spec, tmp_path, False, 1, None)
    with pytest.raises(ConfigurationError, match="import failed"):
        runtime_client(spec, tmp_path, True, 1, None)
    spec = AdapterSpec(kind="python", target="json:dumps")
    assert isinstance(runtime_client(spec, tmp_path, True, 1, None), CallableAdapter)

    async def post(url, data, headers, timeout):
        assert headers == {"Authorization": "Bearer token"} and data == REQUEST.model_dump()
        return {"answer": "yes"}

    monkeypatch.setenv("RG_TEST_KEY", "token")
    monkeypatch.setattr("ragguard.evaluation.adapters.post_json", post)
    http = HTTPAdapter(
        AdapterSpec(kind="http", target="https://example.com/rag", api_key_env="RG_TEST_KEY"), 2
    )
    assert asyncio.run(http.execute(REQUEST, 1)).answer == "yes"
    for url in [
        "http://remote.example/",
        "https://a:b@host",
        "https://host/?q=key",
        "file:///tmp/x",
    ]:
        with pytest.raises(ConfigurationError):
            endpoint(url)


def test_synthetic_generation_is_reviewable_and_reproducible(evaluation_dir):
    docs = [
        Document.model_validate(row)
        for row in json.loads((evaluation_dir / "sources.json").read_text())
    ]
    spec = ProviderSpec(backend="mock", model="fixture")

    def generate():
        return asyncio.run(generate_dataset(docs, spec, count=2, version="draft-v1", seed=3))

    a, b = generate(), generate()
    assert a == b and a.origin == "synthetic" and not a.reviewed and a.split == "development"
    assert all(c.source_ids and c.expected_answer for c in a.cases)
    with pytest.raises(ConfigurationError, match="allow_provider"):
        asyncio.run(
            generate_dataset(
                docs,
                ProviderSpec(
                    backend="openai", endpoint="https://example.com", model="operator-model"
                ),
                count=1,
                version="v1",
            )
        )


@pytest.mark.parametrize(("name", "model"), [("dataset", Dataset), ("suite", Suite)])
def test_evaluation_schema(name, model):
    assert (
        json.loads((ROOT / f"schemas/evaluation-{name}-v1.json").read_text())
        == model.model_json_schema()
    )
