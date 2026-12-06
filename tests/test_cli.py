import json

from conftest import ROOT
from typer.testing import CliRunner

from ragguard import RAGGuard, __version__
from ragguard.cli import app
from ragguard.config import Config

runner = CliRunner()


def test_lifecycle(monkeypatch, tmp_path, framework_projects):
    monkeypatch.chdir(tmp_path)
    assert runner.invoke(app, ["--version"]).stdout.strip() == __version__
    assert runner.invoke(app, ["init"]).exit_code == 0
    assert runner.invoke(app, ["init"]).exit_code == 2
    result = runner.invoke(app, ["config", "validate", "--format", "json"])
    assert result.exit_code == 0 and json.loads(result.stdout)["valid"]
    result = runner.invoke(app, ["rules", "--format", "json"])
    assert len(json.loads(result.stdout)) == 12
    result = runner.invoke(
        app, ["inspect", str(framework_projects / "llamaindex"), "--format", "mermaid"]
    )
    assert result.exit_code == 0 and "-->|" in result.stdout
    result = runner.invoke(app, ["inspect", str(framework_projects / "custom"), "--format", "json"])
    assert json.loads(result.stdout)["architecture"]["components"]


def test_threshold_exit_and_export(tmp_path, monkeypatch, framework_projects):
    monkeypatch.chdir(tmp_path)
    project = framework_projects / "custom"
    report = tmp_path / "run.json"
    args = ["scan", str(project), "--output", str(report), "--format", "json"]
    result = runner.invoke(app, args)
    assert result.exit_code == 1 and not result.stderr
    assert json.loads(result.stdout) == json.loads(report.read_text(encoding="utf-8"))
    assert json.loads(result.stdout) == RAGGuard().scan(project).model_dump(mode="json")
    assert runner.invoke(app, args).exit_code == 2
    assert (
        runner.invoke(app, ["scan", str(project), "--severity-threshold", "critical"]).exit_code
        == 0
    )


def test_internal_and_config_errors(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan", "absent", "--format", "json"])
    assert result.exit_code == 2 and json.loads(result.stderr)["error"]

    def fail(*args, **kwargs):
        raise RuntimeError("SECRET-canary")

    monkeypatch.setattr(RAGGuard, "scan", fail)
    result = runner.invoke(app, ["scan", "--format", "json"])
    assert result.exit_code == 3 and "canary" not in result.stderr


def test_published_schema():
    schema = json.loads((ROOT / "schemas/ragguard-v1.json").read_text(encoding="utf-8"))
    assert schema == Config.model_json_schema()


def test_project_analysis_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text(
        "from langchain_chroma import Chroma\n"
        "from langchain_huggingface import HuggingFaceEmbeddings\n"
        "from langchain_google_genai import ChatGoogleGenerativeAI\n"
        "db = Chroma(embedding_function=HuggingFaceEmbeddings())\n"
        "chat = ChatGoogleGenerativeAI(model='gemini-demo')\n"
        "db.as_retriever(search_kwargs={'k':150})\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text("Example", encoding="utf-8")
    (tmp_path / "broken.py").write_text("def (", encoding="utf-8")
    summary = runner.invoke(app, ["scan", "."])
    machine = runner.invoke(app, ["scan", ".", "--format", "json"])
    assert summary.exit_code == machine.exit_code == 0
    report = json.loads(machine.stdout)
    lines = [" ".join(line.split()) for line in summary.stdout.splitlines()]
    assert lines[:3] == [
        "Project analysis",
        "Files scanned Components Findings",
        f"1 4 {report['summary']['finding_count']}",
    ]
    assert "Framework LangChain" in lines
    assert "Vector database ChromaDB" in lines
    assert "Embedding model Hugging Face" in lines
    assert "Generation model Gemini (gemini-demo)" in lines
    assert "Medium  Missing model timeout configuration" in summary.stdout
    assert any(line.startswith("Review Source attribution not detected") for line in lines)
    assert "broken.py" in summary.stdout and "Coverage: incomplete" in summary.stdout
    assert "+1 more" in summary.stdout


def test_stack_requires_role_evidence(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "requirements.txt").write_text(
        "chromadb\ngoogle-genai\nlangchain\n", encoding="utf-8"
    )
    (tmp_path / "settings.yaml").write_text(
        "embedding:\n  provider: huggingface\n", encoding="utf-8"
    )
    result = runner.invoke(app, ["scan", "."])
    lines = [" ".join(line.split()) for line in result.stdout.splitlines()]
    assert "Framework LangChain (inferred)" in lines
    assert "Vector database ChromaDB (inferred)" in lines
    assert "Embedding model Hugging Face" in lines
    assert "Generation model Not identified in scanned files" in lines


def test_zero_findings_with_no_evaluable_rules(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "service.py").write_text(
        "from pgvector.asyncpg import register_vector\nregister_vector(connection)\n",
        encoding="utf-8",
    )
    report = runner.invoke(app, ["scan", "."])
    assert report.exit_code == 0
    assert "Insufficient evidence to assess any rule." in report.stdout
    assert "12 unassessed" in report.stdout
    assert "did not identify a retrieval or generation step" in report.stdout
