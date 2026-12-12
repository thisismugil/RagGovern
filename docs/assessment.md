# Unified assessment reference

## Run and scope

Use Python 3.11+ with `python -m pip install RagGovern` for a published build or `python -m pip install .` from a reviewed checkout. Install the `http` extra for REST and hosted providers. On Windows use `python -X utf8 -P -m ragguard` if a launcher is blocked or terminal encoding is limited. The installed console command is `ragguard`. Use `--help` on any group and `--show-completion` for supported shells.

| Profile | Engines |
| --- | --- |
| development (default) | Static discovery, architecture and rules |
| pre-production | Static, evaluation, security |
| security-assessment | Security, then risk |
| governance-review | Governance over operator-selected files |
| comprehensive-assurance | All five engines |
| production-readiness | All five, including checks for evaluation thresholds and provisional risk |

`--engine` may be repeated to explicitly select a subset. Selecting risk adds security. Requiring a control adds governance. An explicit subset is a narrower review. Use a protected workflow and disallow arbitrary CLI overrides in deployment jobs. The CLI flags `--suite` and `--governance` add their engines unless an explicit subset is given. Input files declared only in a workflow are used when their engine is selected.

```yaml
version: 1
project_id: knowledge-service
profile: production-readiness
scan_config: ragguard.yaml
suite: evaluation.yaml
baseline: approved.json
security: security.yaml
risk: risk.yaml
governance: governance.yaml
governance_profile: production
concurrency: 2
time_budget_s: 180
fail_static: high
required_controls: [RET01, GEN01, CHG01]
minimum: {retrieval: 85, evidence: 80}
weights: {security: 2, privacy: 2}
priorities: {appetite: high, immediate: 15, short_term: 8}
correlations: {retrieval: [RG005, recall_at_k, token_f1]}
```

The [workflow schema](../schemas/assessment-v1.json) lists all fields. Remove optional inputs that do not exist. The project argument determines scan scope. Relative workflow paths resolve from its parent. Each stage resolves its own nested paths. Use a stable, unique project ID across CI workspaces, otherwise scope hashes the absolute directory. A workflow is trusted input and may authorize local file reads. It cannot declare live permission switches. The operator must separately select `--allow-runtime` for target imports or HTTP, `--allow-provider` for external evaluators, `--active` for the existing fixed service check with an enabled exact allowlist, and `--allow-plugins` for named Python extensions. Static discovery never imports project modules.

Stages are serial. Within each live stage concurrency and duration use the lower of the workflow allowance and the stage budget. Request limits, retry limits and costs are per stage. Progress goes to stderr. Ctrl+C retains completed stages during engine execution. SDK cancellation uses a threading event between stages. Synchronous functions and trusted plugins cannot be forcibly interrupted. Set a CI job timeout and use isolated workers. Check diagnostics and engine states for skipped, unassessed or failed work. An engine marked passed completed execution. Its checks can still fail.

## CLI

| Task | Command |
| --- | --- |
| Initialize and validate scanner configuration | `ragguard init` and `ragguard config validate ragguard.yaml` |
| Discover architecture or run rules | `ragguard inspect . --format mermaid` and `ragguard scan . --format json` |
| Validate and replay | `ragguard dataset validate benchmarks/handbook.json` and `ragguard evaluate examples/trace.yaml --offline` |
| Security and risk | `ragguard security . --format json --output security.json` and `ragguard risk assess security.json --format json --output register.json` |
| Governance and review | `ragguard govern governance.yaml` and `ragguard audit governance.yaml --previous previous-governance.json` |
| Run selected checks | `ragguard assess . --workflow assurance.yaml --format json --output run.json` |
| Reassess with prior governance snapshot | `ragguard assess . --workflow assurance.yaml --previous run.json --format json --output next.json` |
| Compare | `ragguard compare run.json next.json --tolerance 2` |
| Export improvement plan | `ragguard recommend run.json --tracker tracking.json --output plan.json` |
| Export a report | `ragguard report run.json --format html --output report.html` |

Use full technical JSON as the durable interchange format. Text, standalone HTML and Markdown have technical and `--executive` views. Executive JSON omits underlying evidence. CSV contains one normalized issue per row with spreadsheet formula protection. SARIF 2.1.0 includes only safe relative source locations. JUnit includes check statuses, engine execution and a deployment case. Optional technical checks can appear as JUnit failures even when a configured gate allows deployment. Gate using the assessment process exit status. Outputs never overwrite files. Use `--quiet` to suppress regular progress.

## Python

```python
from pathlib import Path
from threading import Event
from ragguard import RAGGuard
from ragguard.assessment import Assessment, AssessmentOrchestrator

cancel = Event()
runner = AssessmentOrchestrator("examples/assessment.yaml")
run = runner.run("examples/flawed", progress=print, cancel=cancel)
assert run.verify_evidence()
plan = RAGGuard.recommend(run)
print(run.readiness.outcome, plan.actions[0].retest)
RAGGuard.report(run, "json", output=Path("first.json"))
prior = Assessment.model_validate_json(Path("first.json").read_bytes())
next_run = RAGGuard.assess("examples/flawed", "examples/assessment.yaml", previous=prior)
print(RAGGuard.compare(prior, next_run, tolerance=2))
```

Individual APIs include `RAGGuard.from_config(...).inspect()`, `.scan()`, `.security()`, `RAGGuard.evaluate(suite, offline=True)`, `ragguard.risk.assess(report, policy)` and `RAGGuard.govern(policy)`. For evaluated baselines see the [metric guide](evaluation.md). Call `verify_evidence()` to check manifest consistency and canonical SHA-256 hashes of embedded engine payloads. Standalone manifests referencing external files use `evidence verify --policy`. Neither proves who collected evidence. Store signed original artifacts separately.

## Scores and release gates

Each score is a percentage. Rule domains average measured passes (1) and failures (0). Architecture uses static rules except timeout, retry and error handling, which contribute to reliability. Each static rule has one vote. Security and privacy use individual security observations, excluding duplicate evaluation imports. Governance uses per-control policy results. Evidence averages completeness flags for applicable controls. An absent document contributes zero completeness. An untested control supplies no positive evidence. The separate governance maturity rubric remains authoritative for design, operation and review periods.

For evaluation, average eligible normalized metric means equally within retrieval, generation or reliability. Lower-is-better scores use one minus the mean. Only fully measured, nonsimulated score units count. Latency, costs, token counts and cosine values keep native units and use their own thresholds. A domain with no measurements is null. Unknown and excluded counts remain separate. An entirely absent domain carries one unknown placeholder. Domain coverage is the number with scores divided by eight. The aggregate averages measured domains using positive weights (default 1) and rounds to two decimals. No aggregate establishes safety or regulatory compliance.

A failed configured threshold, critical security observation, risk policy violation, governance blocker or required control failure overrides the aggregate. An absent required input, skipped engine, simulated evaluation or unmeasured required minimum prevents a green result. Unknown results outside configured gates are reported. A score minimum also requires full coverage in that domain. Exit codes are 0 for meeting the selected gates, 1 for failed gates or insufficient evidence, 2 for invalid top-level configuration or arguments and 3 for internal errors. Stage input errors are retained in partial results with nonzero status.

## Recommendations and retest

Issue identities bind engine, rule, component and source anchor. Repeated observations retain evidence links. Evaluation imports link back to the original metric failure. Correlations group co-occurring rule IDs without claiming a causal relationship. Priority uses severity rank (1–4), linked control count, an appetite flag, linked risk flag and effort rank (0–2) plus dependency count. Defaults are 4, 2, 3, 2 and a penalty of 1 respectively. Mandatory work enters the immediate horizon. Scores at least 15 are immediate and those at least 8 are short term. Dependencies point to prerequisite findings. Review them before scheduling.

Edit the exported tracker fields `owner`, `target` and `status` (open, in_progress, claimed_fixed or accepted). Set `tracking: tracking.json` on the next workflow. User labels never authorize risk acceptance or override a failed gate. Absent items remain pending until compared. Comparisons require compatible scope and policy, matching datasets and evaluators when present, and matching security coverage. A measured passing check or explicit risk closure is required for clearance. Deleted files or removed checks alone do not clear findings. Regressions use percentage point tolerance for equally covered domains. Review new and unverified IDs even if no score moved.

For optional review-only guidance select one action with `recommend run.json --action ID --adviser-suite suite.yaml --allow-provider`. The suite must configure a judge accepting structured output. A fragment additionally needs `--excerpt reviewed.py --allow-source`. Only a short, manually approved fragment is accepted. Remove secrets and proprietary details first. Heuristics can miss sensitive data. Suggestions have a separate advisory priority. Parseable replacements produce a unified diff and are never applied. Structured validation and basic syntax checks cannot guarantee correctness or safety. Review the diff and test changes independently.
