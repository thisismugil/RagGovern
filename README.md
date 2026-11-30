# RagGovern

RagGovern inventories RAG projects and checks their static configuration locally. It parses source as data and attaches source evidence to every finding. Install the release with `python -m pip install RagGovern`. The Python import and console command are both `ragguard`.

## Assess your own project

Point the CLI at your application root. Source files can live anywhere within the included tree. From the application directory, run:

```console
ragguard inspect .
ragguard scan . --format json
```

Run `ragguard scan .` for a terminal summary with files analyzed, component and finding counts, framework, vector database, embedding model and generation model. Repeated findings appear together with their first source location. **Review** marks checks that need human judgment. The JSON report includes every individual finding and its underlying severity.

Look at `architecture.grounding` to see whether RagGovern traced retrieved content into generation. The report includes a path of component IDs that you can look up for filenames and lines. A partial result identifies visible components whose connection still needs evidence. Assembly-only projects and independently deployed services commonly produce partial results.

For custom Python APIs, bind qualified call names to roles in your policy. For a system built in another language or spread across services, supply a portable JSON description of its stages, settings and content flows with `ragguard scan . --architecture topology.json`. Declared settings can trigger policy findings. Runtime grounding and answer quality require additional evidence. [Integration examples and coverage](docs/pipeline-assessment.md)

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

- [Architecture, SDK extension points and Stage 2 handoff](docs/architecture.md)
- [Rule catalog and remediation guidance](docs/rules.md)
- [Configuration, precedence and coverage semantics](docs/configuration.md)
- [Threat model and static analysis limitations](docs/trust-model.md)
- [Implementation decisions](docs/decisions.md)
- [MIT license](LICENSE)
