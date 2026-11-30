import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ragguard import RAGGuard
from ragguard.cli import app
from ragguard.config import Settings
from ragguard.exceptions import ConfigurationError
from ragguard.pipeline import PipelineDeclaration


def result(run, id):
    return next(r for r in run.results if r.rule_id == id)


@pytest.mark.parametrize("name", ["x.py", "billing/jobs/tuesday.py", "arbitrary/deep/path/q.py"])
def test_behavior_drives_recognition_across_layouts(name, source, guard):
    source(
        """import logging
async def main(a, b, v):
    rows = await a.anything(query_embeddings=v, n_results=8)
    logging.info("%s", rows)
    excerpts = " ".join(it.text for it in rows)
    prepared = [{"role": "user", "content": f"private fixture text {excerpts}"}]
    return await b.whatever(model="demo", messages=prepared)
""",
        name,
    )
    run = guard.scan()
    graph = run.architecture
    nodes = {c.id: c for c in graph.components}
    assert [nodes[n].kind for n in graph.grounding.example_path] == [
        "retriever",
        "context",
        "context",
        "generation",
    ]
    assert graph.grounding.status == "traced"
    assert all(nodes[n].evidence.file == name for n in graph.grounding.example_path)
    assert result(run, "RG012").status == "passed"
    assert result(run, "RG009").status == "failed"
    assert "private fixture text" not in run.model_dump_json()


@pytest.mark.parametrize(
    "code",
    [
        "docs = retrieve(q)\ngenerate_answer(q)",
        "docs = retrieve(q)\ngenerate_answer(q, timeout=docs)",
        "docs = retrieve(q)\ntext = ' '.join('fixed' for item in docs)\ngenerate_answer(text)",
        "docs = retrieve(q)\ntext = [{'content': q, 'metadata': docs}]\ngenerate_answer(text)",
        "docs = retrieve(q)\nif choice:\n    docs = other\ngenerate_answer(docs)",
        "client = ChatOpenAI()\nsearcher = index.as_retriever()",
        "def a():\n    return retrieve(q)\ndef b():\n    return generate_answer(q)",
    ],
)
def test_unconnected_parts_do_not_establish_rag(code, source, guard):
    source(code, "rag/retriever/generator.py")
    run = guard.scan()
    assert run.architecture.grounding.status == "partial"
    assert not run.architecture.grounding.example_path
    assert result(run, "RG012").status != "passed"
    assert not any(t.name == "Custom Python RAG" for t in run.inventory.technologies)


def test_model_and_retriever_invocations(source, guard):
    source("llm = ChatOpenAI()\nr = db.as_retriever()\ndocs = r.invoke(q)\nllm.invoke(docs)")
    graph = guard.inspect().architecture
    assert graph.grounding.status == "traced"
    assert [c.name for c in graph.components if c.id in graph.grounding.example_path] == [
        "r.invoke",
        "llm.invoke",
    ]


def test_role_bindings_apply_only_to_observed_calls(source, tmp_path):
    source("from internal.api import send as s, pick as p\ns(p(q))", "tree/main.py")
    policy = source(
        """version: 1
role_bindings:
  internal.api.pick: retriever
  internal.api.send: generation
  internal.api.unused: cache
""",
        "policy.yaml",
    )
    run = RAGGuard.from_config(policy).scan(tmp_path)
    assert run.architecture.grounding.status == "traced"
    assert [c.name for c in run.architecture.components] == [
        "internal.api.pick",
        "internal.api.send",
    ]


def declaration():
    return {
        "version": 1,
        "stages": [
            {"id": "archive", "role": "retriever", "settings": {"top_k": 999}},
            {"id": "merge", "role": "reranker"},
            {"id": "speak", "role": "generation", "settings": {"temperature": 0.2}},
        ],
        "content_flows": [
            {"source": "archive", "target": "merge"},
            {"source": "merge", "target": "speak"},
        ],
    }


def test_language_neutral_governance(source, tmp_path):
    source("package main", "application.go")
    source(json.dumps(declaration()), "external/components.json")
    args = [str(tmp_path), "--architecture", "external/components.json", "--format", "json"]
    sdk = RAGGuard(Settings(project=tmp_path, architecture_file=Path("external/components.json")))
    run = sdk.scan()
    assert run.architecture.grounding.status == "declared"
    assert result(run, "RG005").findings[0].evidence.file == "external/components.json"
    assert result(run, "RG012").status == "not_assessed"
    assert result(run, "RG009").status == "not_assessed"
    for command in ("scan", "inspect"):
        output = CliRunner().invoke(app, [command, *args])
        assert output.exit_code == 0, output.output
        assert json.loads(output.stdout)["architecture"] == run.architecture.model_dump(mode="json")


def test_manifest_validation(source, tmp_path):
    doc = declaration()
    doc["content_flows"][0]["source"] = "typo"
    source(json.dumps(doc), "bad.json")
    for name in ["bad.json", "../outside.json", "absent.json"]:
        with pytest.raises(ConfigurationError):
            RAGGuard(Settings(project=tmp_path, architecture_file=Path(name))).inspect()


def test_folder_names_alone_are_not_evidence(source, guard):
    source("x = 4", "rag/embeddings/retriever/generation.py")
    assert guard.scan().architecture.grounding.status == "not_observed"


def test_portable_schema():
    path = Path(__file__).resolve().parents[1] / "schemas" / "pipeline-v1.json"
    assert json.loads(path.read_text(encoding="utf-8")) == PipelineDeclaration.model_json_schema()


@pytest.mark.parametrize(
    "statement", ["from .zeta import take as pick", "from library.zeta import take as pick"]
)
def test_imported_retriever_returns_are_linked_with_call_site(statement, source, guard):
    source(
        "def take(index, q):\n    return index.query(query_embeddings=q, n_results=3)",
        "library/zeta.py",
    )
    source(
        statement
        + "\ndef run(x, q, engine):\n    hits = pick(x, q)\n    return engine.send(model='test', messages=[{'content': hits}])",
        "library/alpha.py",
    )
    graph = guard.inspect().architecture
    assert graph.grounding.status == "traced"
    flow = next(e for e in graph.relationships if e.content_input)
    assert flow.via.file == "library/alpha.py" and flow.via.line == 3
    nodes = {c.id: c for c in graph.components}
    assert nodes[flow.source].evidence.file == "library/zeta.py"
    assert nodes[flow.target].evidence.line == 4


def test_opaque_import_does_not_propagate_retrieved_content(source, guard):
    source("from unknown import transform\nx = transform(retrieve(q))\ngenerate_answer(x)")
    graph = guard.inspect().architecture
    assert graph.grounding.status == "partial"
    ids = {c.id for c in graph.components}
    assert all(e.source in ids and e.target in ids for e in graph.relationships)
