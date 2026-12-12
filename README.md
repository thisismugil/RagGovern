# RagGovern

**Local assessment and release checks for retrieval-augmented generation.** Run a source review on a pull request, replay a labeled dataset, connect security findings to business risks and test release controls against dated evidence. Export the same run for engineers and reviewers. No hosted service, database or telemetry is required.

## Quick start for this checkout

Use Python 3.11 or later. In a fresh virtual environment at the repository root, run the following commands. The install uses the local source, including features that have not yet shipped on PyPI.

```console
python -m pip install -e ".[dev,http]"
python -P -m ragguard --version
python -P -m ragguard init
python -P -m ragguard assess examples/flawed --workflow examples/assessment.yaml --format json --output run.json
```

The offline example intentionally returns **exit 1**. It replays four synthetic handbook questions and checks a project with disabled tenant isolation. Keep the output and inspect the reasons.

```console
python -P -m ragguard report run.json --executive --format html --output executive.html
python -P -m ragguard report run.json --format html --output engineering.html
python -P -m ragguard recommend run.json --output plan.json --tracker tracking.json
```

For your own code, start with `python -P -m ragguard assess .`. This defaults to a local static assessment. Use a reviewed workflow to add the other engines. No profile enables live execution, model requests, plugins or active service checks. Use new filenames for subsequent reports.

| Need | Guide |
| --- | --- |
| Profiles, SDK, scores, recommendations and commands | [Unified reference](docs/assessment.md) |
| Run the four example applications | [Examples](examples/README.md) |
| Plugin compatibility and trust | [Plugin guide](docs/plugins.md) |
| Deployment gates and troubleshooting | [CI and operational guide](docs/operations.md) |
| Build and prepare a release | [Release process](docs/release.md) |

## How it works

RagGovern is a Python CLI and SDK for inspecting and testing retrieval-augmented generation (RAG) applications. Use it to trace how documents reach a model, measure which documents a system retrieves, check generated answers and citations against reference data, and enforce quality thresholds in CI. It works with custom project layouts and applications behind an API.

The static scanner reads local source files without starting the application. Its 12 rules flag issues such as missing timeouts and potentially sensitive logging, with locations, evidence and suggested actions. The evaluation engine scores individual test cases from recorded responses or an explicitly authorized live adapter. Each report shows what was measured, what evidence was missing and which acceptance thresholds failed.

## Test governance controls

A good answer score alone cannot tell you who approved a model, whether users can retrieve another team's records or whether a rollback has been tested. RagGovern connects local scan, evaluation, security and risk reports to 21 original controls across 16 domains. It reports technical outcomes, design approvals and operating evidence separately.

```console
python -P -m ragguard controls list
python -P -m ragguard policy validate governance.yaml
python -P -m ragguard govern governance.yaml --output assessment.json --evidence-output manifest.json
python -P -m ragguard evidence verify manifest.json --policy governance.yaml
```

Start with the [policy and assurance guide](docs/governance.md) or run the [offline enterprise walkthrough](docs/enterprise-assessment.md). Only open policies you trust. They authorize local file reads. No governance command calls a model, starts an active test or grants certification.

## Install and run

Install the `RagGovern` distribution with Python 3.11 or later. The CLI command and Python import are both named `ragguard`. From your application's root directory, run:

```console
python -m pip install --upgrade RagGovern
python -P -m ragguard scan .
```

The module command uses the same Python interpreter as the installation. It also works on Windows systems where Application Control blocks the generated `ragguard.exe` launcher.

## Assess your own project

Use `inspect` to see which components the scanner recognized and where it found them. Use `scan --format json` to send the complete assessment to a CI job. Both commands accept a project directory, so the application can use its own folder layout.

```console
python -P -m ragguard inspect .
python -P -m ragguard scan . --format json
```

The terminal report shows how many files were analyzed, which components were identified and which rules produced findings. Repeated findings appear with their first source location. **Review** marks a finding that needs human judgment. For example, a retrieval limit may be set by a service outside the repository.

**Read the findings count together with the rule outcomes.** A scan can find a vector database dependency while the retrieval implementation and model settings remain unresolved. If the report shows `0` findings and `12 unassessed`, the scanner lacked the evidence to reach a conclusion on any of its 12 rules. A technology labeled **Not identified in scanned files** may still be present at runtime.

Look at `architecture.grounding` to see whether RagGovern traced retrieved content into generation. The report includes a path of component IDs that you can look up for filenames and lines. A partial result identifies visible components whose connection still needs evidence. Assembly-only projects and independently deployed services commonly produce partial results.

For custom Python APIs, use `role_bindings` in `ragguard.yaml` to map call names to roles such as `retriever` or `generation`. For a system built in another language or spread across services, supply a JSON description of its stages, settings and content flows with `ragguard scan . --architecture topology.json`. The report identifies owner-declared connections separately from paths traced in Python. [Integration examples and coverage](docs/pipeline-assessment.md)

## Develop locally

Python 3.11+ is supported. Development targets Python 3.12. From this repository in an activated virtual environment:

```console
python -m pip install -e ".[dev]"
ragguard init
ragguard config validate
ragguard scan .
ragguard inspect . --format mermaid
ragguard rules --format json
```

## Evaluate a RAG application

From your project directory, run your trace-backed suite with its dataset and recorded responses:

```console
python -P -m ragguard evaluate suite.yaml --offline
```

Use a versioned suite to connect your own traces, Python callable, LangChain runnable, LlamaIndex query engine or HTTP endpoint. Install `RagGovern[http]` for HTTP applications and remote evaluators. Semantic judges and embeddings are optional. [Evaluation guide, CLI and metric definitions](docs/evaluation.md)

## Review security evidence and business risk

Run `python -P -m ragguard security .` for an offline assessment of the selected project. It checks source and configuration for conditions such as disabled TLS verification, literal credentials and disabled retrieval authorization. Use a security policy to review local privacy artifacts, recorded synthetic cases, Stage 2 evaluation reports or existing Bandit and pip-audit JSON results.

```console
python -P -m ragguard security . --format json --output security-report.json
python -P -m ragguard risk assess security-report.json --format json --output risk-register.json
python -P -m ragguard risk register risk-register.json --format csv
```

Use an owner-reviewed risk policy with `--policy` to assign business impact and escalation thresholds. [Security rule catalog and threat model](docs/security.md) · [Risk methodology and decisions](docs/risk.md)

## Python SDK

```python
from pathlib import Path
from ragguard import RAGGuard

guard = RAGGuard.from_config(Path("ragguard.yaml"), profile="ci")
snapshot = guard.inspect(".")
print(snapshot.architecture.mermaid())

run = guard.scan(".")
for result in run.results:
    for finding in result.findings:
        print(finding.rule_id, finding.evidence.file, finding.evidence.line, finding.remediation)
```

`RAGGuard.init(path)` creates a policy. `RAGGuard.validate_config(path)` returns the effective typed settings. `guard.rules()` returns the catalog. JSON output is available from the CLI and through Pydantic's `model_dump_json()`.

## Working with results

Inspection covers Python sources, manifests, structured configuration, documentation and Dockerfile inventory. Recognized RAG roles range from document loading to citation formatting. Directed edges record observed call inputs and receivers. Confidence and diagnostics describe the limits of each assessment. A clean process exit can include unassessed rules.

| Command exit | Meaning |
|---|---|
| 0 | Command succeeded, below the configured finding threshold |
| 1 | Threshold or policy violation, incompatible comparison, or insufficient required evidence |
| 2 | Invalid policy, argument or path |
| 3 | Internal execution or rule error |

Use `--output new-report.json` to create a scan report. A plain scan writes to stdout. The static scanner needs no provider credentials or framework installations.

## Development and packaging

```console
python -m pytest
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m build
python benchmarks/scan.py . 5
```

The wheel and source archive are written to `dist/`. CI covers Windows, Linux and macOS.

- [Architecture and SDK extension points](docs/architecture.md)
- [Rule catalog and remediation guidance](docs/rules.md)
- [Configuration, precedence and coverage semantics](docs/configuration.md)
- [Threat model and static analysis limitations](docs/trust-model.md)
- [Implementation decisions](docs/decisions.md)
- [MIT license](LICENSE)
