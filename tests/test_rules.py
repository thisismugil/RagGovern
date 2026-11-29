import pytest

from ragguard import RAGGuard
from ragguard.config import RuleOverride, Settings
from ragguard.exceptions import ConfigurationError
from ragguard.rules import StaticRule, builtin_rules


def indexed(run):
    return {r.rule_id: r for r in run.results}


@pytest.mark.parametrize(
    ("code", "id", "classification"),
    [
        ("ChatOpenAI()", "RG001", "suspected"),
        ("ChatOpenAI()", "RG002", "suspected"),
        ("ChatOpenAI(context_window=20000)", "RG003", "suspected"),
        ("SentenceSplitter(chunk_size=40,chunk_overlap=40)", "RG004", "suspected"),
        ("retrieve(top_k=-1)", "RG005", "suspected"),
        ("retrieve()", "RG005", "manual_review"),
        ('ChatOpenAI(model="gpt-4o")', "RG006", "confirmed"),
        ("import yaml as y\ny.load(data, Loader=y.Loader)", "RG007", "confirmed"),
        ("import yaml\nyaml.load(data, Loader=external)", "RG007", "manual_review"),
        ("retrieve(top_k=4)", "RG008", "manual_review"),
        ('import logging\nlogging.info("input %s",context)', "RG009", "suspected"),
        ("ChatOpenAI()", "RG010", "manual_review"),
        ("retrieve()", "RG011", "suspected"),
    ],
)
def test_catalog_findings(code, id, classification, source, guard):
    source(code)
    result = indexed(guard.scan())[id]
    assert result.status == "failed" and result.assessed == 1
    f = result.findings[0]
    assert f.classification == classification
    assert f.impact and f.remediation and f.explanation and f.evidence.line
    assert f.evidence.end_line >= f.evidence.line


def test_positive_checks(source, guard):
    source("""import yaml
yaml.safe_load(text)
SentenceSplitter(chunk_size=100, chunk_overlap=10)
try:
    result = generate_answer(model="gpt-4o", timeout=10, max_retries=2, context_size=1000)
except IOError:
    raise
add_citations(result)
""")
    results = indexed(guard.scan())
    for id in ("RG001", "RG002", "RG003", "RG004", "RG007", "RG008", "RG010", "RG011"):
        assert results[id].status == "passed", id
    assert results["RG005"].status == "not_applicable"


def test_unknown_dynamic_partial_and_skips(source, tmp_path):
    source("retrieve(**options)\nChatOpenAI(timeout=deadline)")
    guard = RAGGuard(
        Settings(
            project=tmp_path, enabled_rules=("RG001", "RG005", "RG010"), disabled_rules=("RG010",)
        )
    )
    results = indexed(guard.scan())
    assert results["RG001"].status == results["RG005"].status == "not_assessed"
    assert results["RG010"].status == "skipped"
    source("not valid python ?", "bad.py")
    source("retrieve(top_k=1)")
    assert indexed(guard.scan())["RG005"].status == "not_assessed"


def test_unknown_and_known_in_same_rule(source, guard):
    source("retrieve(top_k=500)\nretrieve(top_k=param)")
    result = indexed(guard.scan())["RG005"]
    assert result.status == "failed" and result.unresolved == 1


def test_fingerprints_ignore_line_numbers_and_separate_sites(source, guard):
    code = "def build():\n    retrieve()\n    retrieve()\n"
    source(code)
    first = indexed(guard.scan())["RG005"].findings
    source("\n\n" + code)
    second = indexed(guard.scan())["RG005"].findings
    assert [f.fingerprint for f in first] == [f.fingerprint for f in second]
    assert (
        len({f.fingerprint for f in first}) == 2
        and first[0].evidence.line != second[0].evidence.line
    )


def test_override_changes_threshold(source, tmp_path):
    source("retrieve(top_k=10)")
    settings = Settings(
        project=tmp_path, overrides={"RG005": RuleOverride(limit=5, severity="critical")}
    )
    run = RAGGuard(settings).scan()
    assert (
        run.summary.threshold_violated and indexed(run)["RG005"].findings[0].severity == "critical"
    )


def test_duplicate_and_failing_plugin(guard):
    base = builtin_rules()[0]
    with pytest.raises(ConfigurationError, match="Duplicate"):
        RAGGuard(rules=(base,))

    def fail(s, limit):
        raise RuntimeError("private fixture detail")

    custom = StaticRule(base.info.model_copy(update={"id": "EXT001"}), fail)
    run = RAGGuard(guard.settings, rules=(custom,)).scan()
    assert (
        indexed(run)["EXT001"].status == "error" and "private fixture" not in run.model_dump_json()
    )


def test_empty_project(guard):
    run = guard.scan()
    assert run.summary.incomplete and all(r.status == "not_assessed" for r in run.results)


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("retrieve(top_k=None)", "failed"),
        ("ChatOpenAI(model=choose_model())", "not_assessed"),
    ],
)
def test_unresolved_and_null_configuration(source, guard, code, status):
    source(code)
    assert indexed(guard.scan())["RG011"].status == status
