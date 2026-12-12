# Architecture and extension contracts

## Unified assessment

```mermaid
flowchart LR
    Workflow --> Orchestrator
    Orchestrator --> Static[Discover and scan]
    Orchestrator --> Eval[Evaluate suite]
    Orchestrator --> Security
    Eval --> Security
    Security --> Register[Risk register]
    Static --> Assurance
    Eval --> Assurance
    Security --> Assurance
    Register --> Assurance
    Assurance --> Analysis[Issues, gates and coverage]
    Analysis --> Plan[Prioritized actions]
    Plan --> Report[Offline exports and comparison]
```

Edges into assurance and evaluation inputs into security are optional. Selecting risk requires security. The static engine shares discovery and graph construction. The orchestrator uses the typed results already in memory. Fresh results replace same-engine file references, including an explicit absence on skipped stages. Original per-engine observations remain in the technical JSON. No pass is inferred from engine completion.

## Governance and assurance

```mermaid
flowchart LR
  Scan[Static results] --> Facts
  Eval[Evaluation report] --> Facts
  Sec[Security report] --> Facts
  Risk[Risk register] --> Facts
  Facts --> Cards[System and model cards]
  Facts --> Tests[Control predicates]
  Catalog[Versioned controls and profiles] --> Tests
  Tests --> Runner[AssuranceRunner]
  Reviews[Design and operating reviews] --> Runner
  Runner --> Evidence[Hashed manifest]
  Runner --> Gates[Policy outcomes and exceptions]
  Runner --> Coverage[Maturity by domain]
  Runner --> Snapshots[Change and reassessment report]
```

The [governance guide](governance.md) documents the local trust boundary. The runner consumes exported reports and documents. It cannot invoke an adapter. Additional requirements enter through typed catalogs and the restricted fact language. Reference mappings are data and have no influence on gate outcomes.

## Static analysis

The CLI and Python SDK enter through `RAGGuard`. A scan produces one `Snapshot` and passes it to the assessment engine. Inspection stops at the snapshot. All locations are project-relative and Python line numbers are one-based and inclusive.

```mermaid
flowchart LR
    CLI --> SDK[RAGGuard]
    App[Python caller] --> SDK
    Policy[Validated Settings] --> SDK
    SDK --> Scanner
    Scanner --> Inventory[ProjectInventory]
    Scanner --> Graph[ArchitectureGraph]
    Scanner --> Observations
    Inventory --> Snapshot
    Graph --> Snapshot
    Observations --> Snapshot
    Snapshot --> Engine[StaticAssessment]
    Rules[RuleRegistry] --> Engine
    Engine --> Run[AssessmentRun]
    Run --> Exporter
```

## How evidence is produced

1. Discovery enumerates regular files in sorted order, prunes protected paths and checks file identity before reading. An inventory entry records discovery even when the file exceeds a parsing limit. Diagnostics identify gaps. Documentation and Dockerfiles are inventoried by name.
2. Manifest readers inspect project dependency tables, requirement lines, setup.cfg options and selected lockfile package tables. YAML, TOML and JSON readers recognize provider declarations and settings under named sections such as `retrieval` and `generation`. A declaration gives evidence of possible use.
3. The Python visitor resolves direct imports, aliases, simple assignments and literal keyword arguments. It handles recognized nested option dictionaries and tracks lexical scopes. Calls that consume another detected call's result produce a directed edge, from producer to consumer. A receiver edge represents a method call on a detected component. Separate configuration sections remain independent until there is evidence of wiring.
4. Each rule evaluates relevant observations or components, counts assessed and unresolved sites, and returns one result. A diagnostic or unknown component prevents a clean pass for the built-in rules. Positive local evidence can establish a pass for the specific criterion in the rule catalog.
5. Reports retain the inventory, architecture, result per rule and summary. The same input and policy produce the same report. Source locations can change while fingerprints remain stable. A fingerprint hashes the rule ID, relative path and a site anchor. The anchor uses scope, symbol and occurrence within that scope. Moving a file, renaming a symbol or inserting an earlier identical call can change its identity.

## Reading the graph

The `grounding` field summarizes retrieval-to-generation content paths. Edges that contribute to these paths carry `content_input`. A simple imported retrieval helper can supply an additional call-site location in `via`. An explicit portable declaration can describe content flows between services. [Pipeline integration and evidence semantics](pipeline-assessment.md)

A confirmed component has a recognized, qualified technology symbol at a call site. An inferred component has a recognized local naming pattern or configuration section. An unknown component preserves a qualified, unclassified call in a recognized technology namespace. Other unsupported expressions may yield no component. An import confirms an import statement in source. A dependency record alone is inferred. Each technology record retains its own evidence and confidence.

`configured` lists recognized keyword names even when their values are expressions. `properties` contains the subset with statically resolved, exportable values. For example, `top_k=choose_limit()` records the setting without guessing its value. A declaration's incoming edges identify observed dependencies. The graph can describe possible wiring in code paths that never run.

## Public extension contracts

The structural protocols live in `ragguard.adapters`. Application code supplies trusted objects to the SDK. A plugin can be a small class with the methods shown below.

| Contract | Method | Integration point |
|---|---|---|
| Scanner | `discover(settings) -> Snapshot` | Inject with `RAGGuard(scanner=...)` to contribute evidence. |
| Rule | `info: RuleInfo` and `evaluate(snapshot, override) -> RuleResult` | Supply an iterable through `rules=`. IDs must be unique across built-ins and extensions. |
| AssessmentEngine | `assess(snapshot, settings) -> AssessmentRun` | Inject through `engine=` to assess existing evidence. |
| ReportExporter | `render(run) -> str` | Inject through `exporter=` for SDK file output, or call directly. |
| RuntimeAdapter | `snapshot() -> Snapshot` | A future host can explicitly obtain evidence and pass it to an engine. |

For example, a caller can compose one built-in rule into a deployment-specific engine.

```python
from ragguard import RAGGuard
from ragguard.core import StaticAssessment
from ragguard.rules import RuleRegistry, builtin_rules

registry = RuleRegistry(r for r in builtin_rules() if r.info.id == "RG007")
guard = RAGGuard(engine=StaticAssessment(registry))
run = guard.scan(".")
```

## Runtime evaluation

The evaluation CLI and `RAGGuard.evaluate` share `EvaluationRunner`. Static assessment and runtime execution have independent policies. Live adapters receive only the query, public case ID and requested filters. Reference answers and relevance labels remain on the evaluator side.

```mermaid
flowchart LR
    Suite --> Runner[EvaluationRunner]
    Dataset --> Runner
    Runner --> Ledger[Rate, cost and request limits]
    Ledger --> Adapter[Trace or authorized runtime client]
    Adapter --> Response[Normalized observation]
    Response --> Metrics
    Dataset --> Metrics
    Metrics --> Provider[Optional budgeted judge or embeddings]
    Metrics --> Report[Case scores and aggregates]
    Provider --> Report
    Baseline --> Compare
    Report --> Compare
    Compare --> Gates[CI thresholds and regression gates]
```

Composed runtime clients implement `execute(request, repeat)`. Judge and embedding plugins implement `complete(system, data)` and `embed(texts)`. Each plugin receives an explicit SDK registration and revision. The existing static snapshot adapter contract remains available. [Evaluation policy and evidence](evaluation.md)

## Security and risk assessment

The security command attaches a local observer to discovery's bounded parser and evaluates a dedicated rule registry. Privacy artifacts, external scanner reports, Stage 2 evaluation gates and recorded synthetic cases contribute typed security records. A separately authorized, fixed-input service check uses the Stage 2 HTTP adapter and budget ledger. Risk assessment consumes the resulting report and owner policy without opening target files or making requests. [Threat model and evidence](security.md) · [Risk register](risk.md)

| Future module | Initial boundary |
|---|---|
| Evaluation extensions | Add versioned rubrics and framework adapters backed by contract tests and known observations. |
| Security and risk extensions | Extend the rule registry, evidence adapters and locally reviewed control references. |
| Governance | Map rule evidence to a versioned control catalog. |
| Assurance | Track evidence provenance, review decisions and assessment coverage. |
| Recommendations | Derive remediations from findings, including evidence and rule identity. |
| Reporting | Render the existing run via a report exporter. |

Keep adapters in optional extras once a real integration requires them. Version new serialized fields and exercise older fixtures when changing contracts.
