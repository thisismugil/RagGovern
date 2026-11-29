import json

from conftest import ROOT
from typer.testing import CliRunner

from ragguard import RAGGuard, __version__
from ragguard.cli import app
from ragguard.config import Config

runner = CliRunner()


def test_lifecycle(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert runner.invoke(app, ["--version"]).stdout.strip() == __version__
    assert runner.invoke(app, ["init"]).exit_code == 0
    assert runner.invoke(app, ["init"]).exit_code == 2
    result = runner.invoke(app, ["config", "validate", "--format", "json"])
    assert result.exit_code == 0 and json.loads(result.stdout)["valid"]
    result = runner.invoke(app, ["rules", "--format", "json"])
    assert len(json.loads(result.stdout)) == 11
    result = runner.invoke(
        app, ["inspect", str(ROOT / "examples/llamaindex"), "--format", "mermaid"]
    )
    assert result.exit_code == 0 and "-->|" in result.stdout
    result = runner.invoke(app, ["inspect", str(ROOT / "examples/custom"), "--format", "json"])
    assert json.loads(result.stdout)["architecture"]["components"]


def test_threshold_exit_and_export(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    project = ROOT / "examples/custom"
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
