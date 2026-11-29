import pytest
from conftest import ROOT

from ragguard import RAGGuard
from ragguard.config import Settings, load_config
from ragguard.exceptions import ConfigurationError


def test_starter_and_no_overwrite(tmp_path):
    path = tmp_path / "ragguard.yaml"
    RAGGuard.init(path)
    assert RAGGuard.validate_config(path).project == tmp_path.resolve()
    assert load_config(path, profile="ci").severity_threshold == "medium"
    with pytest.raises(ConfigurationError):
        RAGGuard.init(path)


def test_precedence_and_nested_merge(source):
    path = source(
        """version: 1
project: app
severity_threshold: low
limits: {max_files: 70}
overrides: {RG003: {limit: 90, severity: high}}
profiles:
  ci:
    limits: {max_file_bytes: 1000}
    overrides: {RG003: {limit: 80}}
""",
        "policy.yaml",
    )
    settings = load_config(
        path,
        environment={"RAGGUARD_PROFILE": "ci", "RAGGUARD_SEVERITY_THRESHOLD": "critical"},
        severity_threshold="medium",
    )
    assert settings.severity_threshold == "medium"
    assert settings.project == path.parent / "app"
    assert settings.limits.max_files == 70 and settings.limits.max_file_bytes == 1000
    assert (
        settings.overrides["RG003"].limit == 80 and settings.overrides["RG003"].severity == "high"
    )
    assert (
        load_config(
            path, environment={"RAGGUARD_SEVERITY_THRESHOLD": "critical"}
        ).severity_threshold
        == "critical"
    )


@pytest.mark.parametrize(
    "text",
    [
        "version: 2",
        "[]",
        "",
        "version: true",
        "version: 1\nproject: []",
        "version: 1\nlimits: {max_files: 0}",
        "version: 1\nbad: x",
        "version: 1\nprofiles: {ci: {project: null}}",
        "version: 1\nx: &a [1]\ny: *a",
        "!!unregistered value",
    ],
)
def test_invalid_documents(text, source):
    with pytest.raises(ConfigurationError):
        load_config(source(text, "bad.yaml"))


def test_invalid_fixture_and_secret_free_errors(source):
    with pytest.raises(ConfigurationError, match="max_files"):
        RAGGuard.validate_config(ROOT / "tests/fixtures/invalid.yaml")
    with pytest.raises(ConfigurationError) as error:
        load_config(
            source("version: 1\nsk-invalid-private-value: sk-fake-private-value", "bad.yaml")
        )
    assert "private-value" not in str(error.value)


def test_bad_rule_or_profile(source):
    with pytest.raises(ConfigurationError, match="Unknown rule"):
        RAGGuard(Settings(enabled_rules=("RG000",)))
    with pytest.raises(ConfigurationError, match="does not accept"):
        RAGGuard.from_config(source("version: 1\noverrides: {RG007: {limit: 1}}", "settings.yml"))
    with pytest.raises(ConfigurationError, match="profile"):
        load_config(profile="absent")
