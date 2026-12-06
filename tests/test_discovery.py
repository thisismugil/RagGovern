import os

import pytest

from ragguard import RAGGuard
from ragguard.config import Limits, Settings
from ragguard.evidence import redact
from ragguard.exceptions import ConfigurationError


def test_files_and_limits(source, tmp_path):
    for path in [
        "src/a.py",
        "src/b.py",
        ".git/private.py",
        "venv/v.py",
        ".env.json",
        ".aws/private.yaml",
        "gen/ignore.py",
        "build/g.py",
        "elsewhere/pyvenv.cfg",
        "elsewhere/h.py",
        "Dockerfile",
        "README.md",
        "src/cache.generated.py",
    ]:
        source("pass", path)
    source("A" * 80, "large.py")
    (tmp_path / "bin.py").write_bytes(b"\x00\x01")
    settings = Settings(project=tmp_path, exclude=("gen/**",), limits=Limits(max_file_bytes=32))
    inv = RAGGuard(settings).inspect().inventory
    assert {f.path for f in inv.files} == {
        "src/a.py",
        "src/b.py",
        "Dockerfile",
        "README.md",
        "large.py",
        "bin.py",
    }
    assert {d.file for d in inv.diagnostics} == {"bin.py", "large.py"}
    inv = (
        RAGGuard(
            Settings(
                project=tmp_path, include=("src/**/*.py", "src/*.py"), limits=Limits(max_files=1)
            )
        )
        .inspect()
        .inventory
    )
    assert len(inv.files) == 1 and inv.diagnostics


@pytest.mark.parametrize(
    ("limit", "value"), [("max_total_bytes", 2), ("max_nodes", 1), ("max_entries", 1)]
)
def test_budget_truncation(limit, value, source, tmp_path):
    source("value = 1")
    source("value = 2", "b.py")
    run = RAGGuard(Settings(project=tmp_path, limits=Limits(**{limit: value}))).scan()
    assert run.summary.incomplete and run.inventory.diagnostics
    assert all(r.status != "passed" for r in run.results)


def test_symlink_escape(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("retrieve(top_k=1)")
    link = project / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        import _winapi

        _winapi.CreateJunction(str(outside), str(link))
    inv = RAGGuard(Settings(project=project)).inspect().inventory
    assert not inv.files and inv.diagnostics[0].file == "escape"
    with pytest.raises(ConfigurationError):
        RAGGuard(Settings(project=link)).inspect()


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        (
            "pyproject.toml",
            '[project.optional-dependencies]\nai=["transformers>=4"]',
            "Hugging Face",
        ),
        ("setup.cfg", "[options]\ninstall_requires =\n  haystack-ai", "Haystack"),
        ("requirements-dev.txt", "qdrant-client>=1\n-r other.txt", "Qdrant"),
        ("uv.lock", '[[package]]\nname="langgraph"', "LangGraph"),
        ("poetry.lock", '[[package]]\nname="pinecone-client"', "Pinecone"),
        ("pdm.lock", '[[package]]\nname="pgvector"', "pgvector"),
        ("Pipfile.lock", '{"default":{"weaviate-client":{}}}', "Weaviate"),
        ("providers.json", '{"provider":"anthropic"}', "Anthropic"),
        ("app.toml", '[retrieval]\nbackend="chromadb"', "Chroma"),
        ("a.yaml", "provider: ollama", "Ollama"),
    ],
)
def test_metadata(name, content, expected, source, guard):
    source(content, name)
    inv = guard.inspect().inventory
    assert [(t.name, t.detection) for t in inv.technologies] == [(expected, "inferred")]


def test_partial_fixture(source, guard):
    source("def unfinished(", "broken.py")
    source(
        "from llama_index.experimental import UndocumentedPipeline\npipeline = UndocumentedPipeline()",
        "unknown.py",
    )
    source(
        '{"api_key": "sk-fixture-DO-NOT-EXPORT", "nested": {"password": "plaintext-fixture-only"}}',
        "config.json",
    )
    run = guard.scan()
    assert run.inventory.diagnostics[0].file == "broken.py"
    assert run.architecture.components[0].detection == "unknown"
    assert run.summary.incomplete and not any(r.status == "passed" for r in run.results)
    assert "DO-NOT-EXPORT" not in run.model_dump_json()
    assert "plaintext-fixture" not in run.model_dump_json()
    assert {e.signal for e in run.inventory.secret_references} == {
        "Credential field: api_key",
        "Credential field: password",
    }


def test_env_evidence_and_sanitization(source, guard):
    source(
        'from os import getenv as read\nimport os\nread("OPENAI_API_KEY", "never-emit-this")\nos.environ["HF_TOKEN"]\n'
    )
    source("generation:\n  model: ${MODEL}\n  auth: sk-fake-private-key\n", "config.yml")
    snap = guard.inspect()
    assert snap.inventory.environment_references == ["HF_TOKEN", "MODEL", "OPENAI_API_KEY"]
    assert "model" not in snap.architecture.components[0].properties
    assert all(s not in snap.model_dump_json() for s in ("never-emit-this", "private-key"))
    assert redact("password=privatevalue") == "[REDACTED]"


def test_bad_configuration_does_not_abort(source, guard):
    source("{broken", "bad.json")
    source("x: &a [1]\ny: *a", "alias.yaml")
    source("x = 1")
    assert len(guard.inspect().inventory.diagnostics) == 2


def test_credential_sources_never_export_values(source, guard):
    source('API_KEY = "fixture-sensitive-value"\nChatOpenAI(api_key=API_KEY, model=API_KEY)')
    snapshot = guard.inspect()
    assert [e.line for e in snapshot.inventory.secret_references] == [1, 2]
    assert "fixture-sensitive-value" not in snapshot.model_dump_json()
    assert "model" not in snapshot.architecture.components[0].properties
    assert redact("password='multiple words'") == "[REDACTED]"
    assert redact("Bearer private.fixture") == "[REDACTED]"


def test_no_target_execution(source, guard):
    source(
        'raise RuntimeError("must never execute")\nfrom absent_dependency import Client\nChatOpenAI(model="gpt-4o")'
    )
    assert guard.inspect().architecture.components[0].kind == "generation"
