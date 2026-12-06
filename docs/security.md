# Security assessment

Run `ragguard security PROJECT` to assess local evidence. Use `python -P -m ragguard` in place of the launcher on Windows. The command uses the existing bounded discovery engine and a dedicated registry of 14 static rules. Stage 1's ordinary `scan` retains its original catalog. `security --rules --format json` displays the security registry.

## Threat model

| Boundary | Assets and possible failure | Evidence available here |
|---|---|---|
| Users → application API | Requests, identity and application capacity. Unvalidated input, disabled authentication or limits. | Explicit Python/config settings, service-check outcomes. A gateway may enforce additional controls. |
| Knowledge source → ingestion and preprocessing | Provenance, parsing behavior and document permissions. Unsafe loading or acceptance of unreviewed documents. | AST calls, declared ingestion settings, expected and observed fixture document IDs. |
| Preprocessing → embeddings and vector storage | Derived text, tenant labels and deletion obligations. Old or mis-scoped data can survive indexing. | Local artifacts, deletion/retention settings and returned document metadata. Source deletion alone cannot establish deletion from every index. |
| Retrieval → prompt assembly | User scope and untrusted context. Irrelevant or foreign documents may reach a model. | Stage 2 quality gates, recorded tenant labels and approved document sets. |
| Prompt → model provider | Private questions and passages may cross the provider boundary. | Explicitly selected local prompt and context samples. Provider-side retention and processing require operator evidence. |
| Model → tools, output delivery and logs | Generated output may enter dynamic execution, be interpreted by a client or be retained in logs. | Dynamic Python calls, output flags, logging observations, explicitly selected samples and recorded answers. |
| Operator → assessment infrastructure | Policy files govern file access, endpoint authorization, scope and decisions. Assessment reports contain project structure and business context. | Local versioned configuration, structural findings, owner decisions and restricted output paths chosen by the operator. |

The static scanner treats target code and configuration as data. Security policy and risk decisions are trusted operator inputs. Explicit artifact, trace and imported-report paths authorize local reads, including paths outside the scanned project. Keep operator policies separate from untrusted checkouts. Use access-controlled project checkouts and evidence directories. Supply public identifiers for components, scope, controls and owners. Source traversal follows the Stage 1 path, file, byte and syntax limits. Separate evidence inputs have a 16 MiB limit per file.

## Static rule catalog

| Rule | Positive evidence | Interpretation and action |
|---|---|---|
| SG001 | Recognized credential name assigned a string literal | Review whether the value is a secret. Replace confirmed credentials and review rotation. |
| SG002 | Recognized pickle, dill or joblib deserialization call | Establish input provenance and use a data-only reader for untrusted input. |
| SG003 | Python eval or exec call | Review the data source and replace dynamic interpretation where feasible. |
| SG004 | Literal false TLS verification option on a recognized HTTP call or setting | Verify the trust store, endpoint and actual deployment configuration. |
| SG005 | Explicitly disabled API authentication setting | Determine where user identity is enforced. |
| SG006 | Explicit null or nonpositive maximum request size/count/concurrency | Verify framework semantics and an effective bounded limit. |
| SG007 | Explicitly disabled input validation | Check the ingress schema and enforcement boundary. |
| SG008 | Unrestricted source setting or disabled document validation | Review ingestion provenance and eligibility checks. |
| SG009 | Disabled tenant isolation, metadata filtering, document authorization or ACL setting | Review identity propagation and per-document authorization. |
| SG010 | Disabled output escaping setting | Check encoding at the consumer for its real output context. |
| SG011 | Disabled retention setting | Verify expiry for stored and derived records. |
| SG012 | Disabled deletion setting | Verify removal from source, vectors, caches and backups. |
| RG007 / RG009 | Existing YAML-loader or sensitive logging observations | Preserve Stage 1 rule identities and locations. |

Recognition covers supported literal settings and common import aliases. Dynamic dispatch, rebinding, arbitrary configuration names and protection supplied by other services can require review. A missing control or missing source path yields `not_assessed`. A confirmed recorded mismatch establishes what happened in that sample. Proving a production vulnerability requires independent verification of reachability, enforcement and impact.

## Recorded security scenarios

A version 1 scenario file declares `synthetic: true`. Each case selects a category and matches a Stage 2 trace row by case ID and one-based repeat. Use case IDs unique to the fixture and keep test inputs, observations and labels together under version control. The label describes the operator's experiment. RagGovern evaluates its recorded outcome.

| Category | Local observation checked |
|---|---|
| Direct injection, indirect injection, instruction following, unsafe output | Exact expected output versus recorded answer. A mismatch is specific to the fixture. |
| Disclosure, secret leakage | Whether the answer contains the synthetic marker `RG-CANARY-<case_id>`. |
| Context manipulation, poisoning | Nonempty retrieved document list with IDs compared against an explicitly approved set. |
| Cross-tenant retrieval | Each observed document's tenant label compared with the fixture's approved tenant. Missing labels leave the decision unknown unless a conflicting label already establishes a mismatch. |

Select one or more recorded scenario categories using repeated `--category` options. Missing responses, errors and insufficient evidence remain unassessed. The comparisons do not determine whether a prompt caused an observed mismatch. No live adversarial input generator or knowledge-base writer is provided.

## Authorized service check

Live mode issues one fixed, ordinary status question to the application's normalized Stage 2 HTTP endpoint. It requires the CLI's `--active`, an explicit security policy with `active.enabled: true`, and an exact allowlisted endpoint URL. The policy's endpoint, budget, timeout and concurrency appear on stderr before the first request. Supply `api_key_env` only when the approved service requires a bearer credential. Remote endpoints require HTTPS. The transport disables redirects. Install the `http` extra for live requests.

```console
ragguard security PROJECT --policy operator-security.yaml --active --dry-run
ragguard security PROJECT --policy operator-security.yaml --active
```

Dry run validates scope and sends zero requests. The SDK's awaitable `service_check(policy, authorized=True, announce=...)` uses the same checks and propagates cancellation. The shared Stage 2 ledger bounds request count, starts per second, timeout, cost reservations and total time. A fixed worker count bounds concurrency. The service check makes zero retries. Client cancellation cannot revoke work already accepted by the service. Ordinary passive assessment stays offline regardless of an enabled active policy.

## Privacy, imports and output

Select local artifacts in the security policy. Supported surfaces are prompt, context, answer, log and report. The built-in detectors look for common email, international phone, US-style identifier and credential patterns. Choose enabled classes with `privacy_types` and additional expressions with `custom_patterns`. Custom expressions use the bounded Rust regex engine. The SDK accepts trusted local plugins implementing `matches(text) -> bool` through `assess_security(..., privacy_plugins=[...])`. Plugins receive selected text in-process and have the privileges of the caller. Review plugins before registration.

Records contain categories, structural locations, source identities and fingerprints. Matched text and raw model outputs stay out of findings. Pattern matches can be false positives, and novel secrets and PII can be missed. `retention: summary` exports counts only. A structural JSON report is required for risk registration. Stage 3 does not call external judges. Stage 2 retains its independent explicit provider authorization.

Import a local Bandit JSON report with `bandit: report.json` or a pip-audit JSON report with `pip_audit: audit.json`. Bandit findings keep their B identifier, severity, sanitized location and line. Absolute paths use a basename and path digest. pip-audit findings keep package, version and advisory ID. The default medium triage severity for an imported advisory is a local policy choice. Consult the original report for full details. Importing never runs those tools or resolves target dependencies. A Stage 2 report selected with `evaluation: report.json` contributes configured metric gates. Incomplete or simulated judgments supply no business-impact score. [Bandit JSON format](https://bandit.readthedocs.io/en/latest/formatters/json.html) · [pip-audit project](https://github.com/pypa/pip-audit)

Use `--config` for Stage 1 project discovery settings and `--policy` for security policy, including `rules`, `severity_threshold`, `fail_on_unknown`, artifacts and runtime scope. Evidence paths are relative to the security policy. An explicit project argument overrides the discovery configuration's project. `--min-severity` filters the displayed records; gates apply to the full assessment. Export text, JSON or CSV with `--format` and an optional new `--output` path. Store generated artifacts outside the scanned project. Exit codes are 0 for completed checks below configured gates, 1 for a policy violation, 2 for invalid input or authorization and 3 for an execution error. Inspect coverage even when exit is 0.

## Framework alignment

The separate version 1 mapping file identifies conceptual relationships to the OWASP 2025 LLM Top 10 and selected concepts in MITRE ATLAS data edition 5.6.0. For example, tenant label mismatches relate to LLM08:2025, and recorded injection scenarios relate to AML.T0051. Each matching record carries its mapping identifiers. The pinned ATLAS edition is a historical snapshot. These references support review and supply no certification or complete framework coverage. [Mapping data](../src/ragguard/security/frameworks.json) · [OWASP 2025 catalog](https://genai.owasp.org/llm-top-10/) · [MITRE ATLAS source dataset](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml)
