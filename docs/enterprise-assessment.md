# Enterprise walkthrough · staff handbook assistant

Run the Python block in a trusted environment with RagGovern installed. It creates an isolated directory and prints the location. Every record, decision and trace is fictional. The scanner reads a source declaration without importing LangChain. Evaluation replays three recorded answers offline. This demonstrates the assessment workflow and makes no claim about a production service.

```python
import json
from datetime import UTC, datetime
from pathlib import Path
from tempfile import mkdtemp

from ragguard import RAGGuard
from ragguard.config import Settings
from ragguard.governance import catalog, authorized, read_policy
from ragguard.risk import RiskPolicy, assess
from ragguard.security import SecurityPolicy

root = Path(mkdtemp(prefix="staff-handbook-"))
project = root / "application"
project.mkdir()
today = datetime.now(UTC).date().isoformat()


def save(name, data):
    text = (
        data.model_dump_json(indent=2)
        if hasattr(data, "model_dump_json")
        else json.dumps(data, indent=2)
    )
    (root / name).write_text(text, encoding="utf-8")


save("catalog.json", catalog())
(project / "settings.yaml").write_text("tenant_isolation: false\n", encoding="utf-8")
(project / "pipeline.py").write_text(
    'from langchain_openai import ChatOpenAI\nmodel = ChatOpenAI(model="staff-v2", timeout=10)\n',
    encoding="utf-8",
)
(root / "prompt.txt").write_text("Answer only from staff handbook sources.", encoding="utf-8")
app = RAGGuard(Settings(project=project))
save("scan.json", app.scan())
security = app.security(SecurityPolicy())
save("security.json", security)
save("risks.json", assess(security, RiskPolicy()))

cases, rows = [], []
for key, query, answer in [
    ("travel", "Who approves travel?", "Department lead"),
    ("it", "Where do I request a laptop?", "Service desk"),
    ("leave", "When does leave renew?", "January"),
]:
    request = {"case_id": key, "query": query}
    cases.append({**request, "expected_answer": answer, "relevant_documents": {key: 1}})
    response = {"answer": answer, "documents": [{"id": key, "text": answer}]}
    rows.append({"request": request, "response": response})
save(
    "gold.json",
    {
        "version": 1,
        "dataset_version": "1",
        "origin": "golden",
        "split": "development",
        "cases": cases,
    },
)
save("trace.json", {"version": 1, "rows": rows})
save(
    "suite.json",
    {
        "version": 1,
        "dataset": "gold.json",
        "k": 1,
        "adapter": {"kind": "trace", "target": "trace.json"},
        "metrics": ["token_f1", "recall_at_k"],
        "minimum_samples": 3,
    },
)
save("evaluation.json", RAGGuard.evaluate(root / "suite.json", offline=True))

(root / "quality-design.txt").write_text(
    "QA-7. Review recall and F1 before each release.", encoding="utf-8"
)
policy = {
    "version": 1,
    "system": {
        "id": "staff-guide",
        "purpose": "Answer internal handbook questions",
        "owner": "People Operations",
        "environment": "production",
        "business_context": "Employee self-service",
        "user_groups": ["staff"],
        "geography": ["India"],
        "criticality": "medium",
        "lifecycle": "pilot",
        "classifications": ["internal"],
        "dependencies": ["hosted inference"],
    },
    "models": [
        {
            "role": "generation",
            "identifier": "staff-v2",
            "provider": "ExampleCo",
            "revision": "2026-01",
            "deployment": "private endpoint",
        }
    ],
    "inputs": {
        "static": "scan.json",
        "scanned_on": today,
        "evaluation": "evaluation.json",
        "security": "security.json",
        "risk_register": "risks.json",
        "tracked": {"prompts": ["prompt.txt"]},
    },
    "profiles": {
        "production": {
            "approved_models": ["staff-v2"],
            "approved_providers": ["ExampleCo"],
            "thresholds": {"token_f1": 0.95, "recall_at_k": 0.9},
            "max_risk": 8,
            "required": ["GEN01", "RET01", "CHG01", "MON01"],
            "assignments": {
                "GEN01": {"owner": "Quality lead"},
                "RET01": {"owner": "Platform lead", "status": "in_progress"},
                "CHG01": {"owner": "Release manager"},
                "MON01": {"owner": "Risk team"},
            },
        }
    },
    "evidence": [
        {
            "control": "GEN01",
            "kind": "design",
            "path": "quality-design.txt",
            "observed": today,
            "phase": "design",
            "decision": "approved",
            "reviewer": "QA reviewer",
        }
    ],
}
save("governance.json", policy)
path = root / "governance.json"
report = RAGGuard.govern(path)
save("assessment.json", report)
save("inventory.json", report.inventory)
save("manifest.json", report.manifest)
assert report.manifest.verify(authorized(read_policy(path)[0], path))
by_id = {r.control: r for r in report.controls}
assert by_id["GEN01"].conclusion == "effective"
assert by_id["RET01"].technical == "failed"
assert by_id["CHG01"].operation == "not_tested"
assert report.deployment == "failed"
print(root)
print("Blocked by", report.blockers)
for key in policy["profiles"]["production"]["required"]:
    result = by_id[key]
    print(key, result.technical.value, result.design.value, result.operation.value)
```

The exported catalog is a copy of the bundled controls. Do not import that copy into the same policy. Each control must have a unique ID.

In the printed directory, inspect the evidence and test a change using a new output path.

```console
python -m ragguard evidence verify manifest.json --policy governance.json
python -m ragguard inventory governance.json --format json
python -m ragguard maturity governance.json
python -m ragguard audit governance.json --previous assessment.json --output second.json
```

The assessment intentionally returns a failed gate. The quality check has a design decision and complete point-in-time measurements. The disabled isolation setting requires review and remediation. There is no release approval, and the risk register lacks business ratings. Review the related finding IDs in the manifest, assign likelihood and impact through the risk process, enforce access restrictions, test isolation against controlled examples and obtain a real release decision. Re-run after changing the prompt file to see targeted reassessment suggestions. A successful replay cannot establish historical operating effectiveness.
