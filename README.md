# RagGovern

RagGovern is a Python CLI and SDK for inspecting and testing retrieval-augmented generation (RAG) applications. Use it to trace how documents reach a model, measure which documents a system retrieves, check generated answers and citations against reference data, and enforce quality thresholds in CI. It works with custom project layouts and applications behind an API.

The static scanner reads local source files without starting the application. Its 12 rules flag issues such as missing timeouts and potentially sensitive logging, with locations, evidence and suggested actions. The evaluation engine scores individual test cases from recorded responses or an explicitly authorized live adapter. Each report shows what was measured, what evidence was missing and which acceptance thresholds failed.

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
ragguard scan examples/langchain
ragguard inspect examples/llamaindex --format mermaid
ragguard rules --format json
```

For an example with a threshold violation, run `ragguard scan examples/custom --format json`. The logging call that receives retrieved context produces a high-severity RG009 finding and exit code 1. Its evidence includes the relative file, source lines and logging function. The report omits the logged content.

## Evaluate a RAG application

From a source checkout, run the bundled support-handbook example on Python 3.11 or later.

```console
python -m pip install -e ".[dev]"
python -P -m ragguard evaluate examples/evaluation/suite.yaml --offline
python -P -m ragguard evaluate examples/evaluation/live.yaml --allow-runtime
```

The first command after installation replays three example queries. All three retrieved the expected passage at rank one. Two cited the correct source, so citation correctness is **66.7%**. Raising its threshold in the suite from `0.65` to `0.90` makes the evaluation fail. The second evaluation runs the local extractive application on a separate held-out question.

Use a versioned suite to connect your own traces, Python callable, LangChain runnable, LlamaIndex query engine or HTTP endpoint. Install `RagGovern[http]` for HTTP applications and remote evaluators. Semantic judges and embeddings are optional. [Evaluation guide, CLI and metric definitions](docs/evaluation.md)

## Python SDK

```python
from pathlib import Path
from ragguard import RAGGuard

guard = RAGGuard.from_config(Path("ragguard.yaml"), profile="ci")
snapshot = guard.inspect("examples/langchain")
print(snapshot.architecture.mermaid())

run = guard.scan("examples/custom")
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
| 1 | A finding reached the severity threshold |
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
python benchmarks/scan.py examples 5
```

The wheel and source archive are written to `dist/`. The source tree includes three small framework examples and fixtures for incomplete or sensitive input. CI covers Windows, Linux and macOS.

- [Architecture and SDK extension points](docs/architecture.md)
- [Rule catalog and remediation guidance](docs/rules.md)
- [Configuration, precedence and coverage semantics](docs/configuration.md)
- [Threat model and static analysis limitations](docs/trust-model.md)
- [Implementation decisions](docs/decisions.md)
- [MIT license](LICENSE)
