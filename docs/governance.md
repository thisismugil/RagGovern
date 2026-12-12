# Governance and assurance · version 1

A release reviewer can ask three separate questions. Did a technical check pass? Has someone reviewed the design? Did the control operate throughout the period? The report keeps those answers separate. This is a local decision aid. It cannot establish legal applicability, verify signatory authority, certify compliance or replace an independent audit.

## First assessment

Save this as `governance.yaml` in a trusted working directory. A first run with only this file should **block** deployment. It has no reviewed design, operating records or measured results.

```yaml
version: 1
system:
  id: employee-help
  purpose: Answer questions about internal policies
  owner: People Operations
  environment: production
  classifications: [internal]
models:
  - role: generation
    provider: ExampleCo
    identifier: guide-v2
    revision: "17"
profiles:
  development:
    required: [GEN01]
    require_owners: false
  staging:
    required: [GEN01, RET01]
  production:
    approved_models: [guide-v2]
    approved_providers: [ExampleCo]
    thresholds: {recall_at_k: 0.9, token_f1: 0.85}
    prohibited: {temperature: [1.5, 2.0]}
    max_risk: 8
    minimum_coverage: 0.8
    required: [GEN01, MOD01, CHG01, RET01, MON01]
    assignments:
      CHG01: {owner: Release manager, frequency_days: 30, severity: critical}
      GEN01: {owner: Evaluation lead}
      RET01: {owner: Platform lead, evidence: [isolation_test]}
    weights: {retrieval: 2, security: 2}
    deployment:
      all_of:
        - {fact: system.owner, op: present}
        - {fact: control.CHG01, value: passed}
    interval_days: 30
    retention_days: 365
    freshness_days: 90
    minimum_evidence: 1
    minimum_observations: 2
```

Use one policy per system and deployment scope. Profiles are independent. An explicit environment mismatch blocks deployment. The default profile is production. The [executable walkthrough](enterprise-assessment.md) produces the complete inputs, report, cards, catalog and manifest from scratch.

```console
python -m ragguard policy validate governance.yaml
python -m ragguard controls list --policy governance.yaml --format json
python -m ragguard controls test governance.yaml --control CHG01
python -m ragguard inventory governance.yaml --output cards.json
python -m ragguard govern governance.yaml --profile production --output run.json --evidence-output evidence.json
python -m ragguard evidence verify evidence.json --policy governance.yaml
python -m ragguard audit governance.yaml --previous run.json --start 2026-01-01 --end 2026-03-31 --format json
python -m ragguard maturity governance.yaml --domain retrieval
```

`govern`, `audit` and `controls test` run the same assessment. Repeat `--domain` or `--control` to select a subset. The two filters intersect. Filtered reports cannot authorize full deployment. UTC dates are inclusive. The default is today, or the chosen end date for a single point. Inventory and maturity export their respective sections. All output files are JSON and must be new. Exit 0 indicates a completed command without a blocked gate, 1 a blocked assessment or failed integrity check, 2 invalid input and 3 an internal error. Inventory is informational. Validation checks policy structure, IDs and catalogs, leaving report and document inspection to execution.

```python
from ragguard import RAGGuard
from ragguard.governance import AssuranceRunner, Report

result = RAGGuard.govern("governance.yaml")
for test in result.controls:
    print(test.control, test.design, test.operation, test.limitations)
runner = AssuranceRunner("governance.yaml", profile="production")
next_result = runner.run(previous=result)
```

## Inputs, inventory and change tracking

Use JSON or bounded safe YAML. See the [schema](../schemas/governance-v1.json). Add the following top-level keys only for available evidence. All relative paths resolve beside the policy.

```yaml
inputs:
  static: scan.json
  scanned_on: 2026-03-31
  evaluation: evaluation.json
  security: security.json
  risk_register: register.json
  tracked:
    prompts: [prompts/answer.txt]
    dependencies: [uv.lock]
    baseline: [approved-baseline.json]
evidence:
  - {control: CHG01, phase: design, kind: design, path: procedure.pdf, observed: 2026-03-10, decision: approved, reviewer: Control reviewer}
  - control: CHG01
    phase: operation
    kind: change_approval
    path: tickets.pdf
    observed: 2026-03-28
    reviewer: Release reviewer
    decision: approved
    sampling: {population: 50, size: 10, method: Random selection from release log}
exceptions:
  - control: RET01
    system: employee-help
    profile: production
    justification: Pilot restricted to synthetic public records
    approver: Risk committee chair
    approved: 2026-03-01
    expires: 2026-04-01
```

Use the full Stage 1 scan, Stage 2 evaluation, Stage 3 security and risk register JSON reports. Supply the actual scan date because Stage 1 lacks one. Check system identity, dataset representativeness, timestamps, versions and scope before import. The software cannot independently bind reports to a deployment. Trace replays describe recorded behavior. Metric gates require measured coverage of all samples, successful requests and no simulated evaluator. Direction comes from the metric definition. Missing, partial or skipped measurements cannot satisfy a threshold. Provisional or incomplete risk data cannot produce an affirmative risk-limit result. An observed over-limit rating can still block the gate. Risk IDs link through security finding IDs. The risk register remains the source for acceptance decisions.

System and model cards record field provenance, including unknown values. Roles are generation, embedding, reranker, classifier and evaluator. Supply the deployment, license, approved usage, limitations, evaluations and changes manually where unavailable. A role and exact identifier may enrich one unambiguous entry. Conflicting revisions or providers remain separate. An inferred component cannot establish permission to use a model.

The snapshot hashes observable model declarations, embedding and retrieval properties, detected dependencies, policy and catalog definitions, evaluation settings, security results and risk decisions. Track template, lock and baseline files explicitly for byte-level change detection. A prior report must match the profile and system. Each changed section lists controls to retest. Changes are recommendations and do not prove a defect. Unobserved runtime changes cannot be detected. Use an external scheduler to run at or before `next_review`. Configure CI to archive each full report securely, supply the last reviewed report and check exit status.

## Policy and control tests

See the [21 original controls](../src/ragguard/governance/catalog.json). Add controls inline in `controls` or import `catalogs: [internal.yaml]`. Each catalog contains `version: 1` and a nonempty `controls` array. Copy a definition, assign a new ID and revise the objective, test, applicability, evidence kinds, monitoring tracks and remediation. Duplicate IDs are rejected. Use profile assignments to override applicability with `applies_when`, severity, named owner, review cadence and additional evidence kinds. Track remediation with `status`, `review` and `due`. A status annotation alone cannot approve an exception or change a result.

Conditions are literal dictionary lookups. Compose nonempty `all_of`, `any_of` and unary `negate` nodes. Leaves use `fact`, `op` and `value`. Scalar operators are `eq`, `ne`, `gte`, `lte` and `in` (list operand). List facts support `subset` and `excludes`. Use `present` without a value. No Python, templates, shell expansion or plugin imports are evaluated. Missing facts remain unknown under negation. Decisive false AND or true OR results prevail over unknowns. Evaluation errors take priority.

| Fact | Meaning |
| --- | --- |
| `system.<field>` | Submitted system metadata |
| `models.identifier`, `models.provider`, `approved`, `versioned` | Inventory lists, both allowlists and revision coverage |
| `grounding`, `static.RG001`, `config.temperature`, `configuration` | Static grounding, rule status, observed property list and prohibition check |
| `security.SG009` | Aggregated security rule status |
| `metric.token_f1`, `quality` | Eligible metric mean and configured thresholds |
| `risks.max`, `risk_limit` | Highest supported exposure and appetite test |
| `control.CHG01` | Unwaived policy result available to deployment conditions |

An explicit false applicability condition excludes a control. Missing applicability evidence remains in the denominator. Control policy results include passed, failed, not_assessed, not_applicable and error. By default every applicable control is required. Selecting a required subset only narrows the gate. It leaves coverage visible. Named owners are required by default. A catalog role describes the responsible function and cannot fill the assignment.

Design needs a dated reviewer decision for kind `design` or a catalog evidence kind. Manual and combined tests also require approved operating records for each expected kind. Automated predicates can establish point-in-time operation. Extra required kinds always need reviewed records. The stricter of review frequency and freshness sets the maximum gap. For intervals require at least two distinct dates and distinct artifact digests per required kind, including automated tests, with no excessive gap to either boundary. An explicit rejection or failed technical predicate defeats positive evidence. Sample sizes are recorded and bounded by the declared population. Reviewers determine sample adequacy. The engine does not infer the contents of submitted files.

A waiver needs an exact system, control and profile, a named human approver, justification and dates. Both today and the period end must fall in the approval interval. Expiration is exclusive. Exceptions affect only the direct control gate. They cannot turn a failed assessment into a pass, waive errors or bypass a separate deployment condition.

## Maturity and evidence integrity

Applicable controls include unknown and untested items. Control coverage counts effective designs. Assessment coverage counts effective, ineffective and partially effective conclusions. Evidence completeness counts documented design and sufficient operating evidence with available technical checks. Each fraction uses the applicable denominator. Weighted effectiveness sums weights of effective controls divided by all applicable weights. Each control inherits its domain weight, default 1. No applicable population yields null ratios. High unresolved rated risks and unrated risks appear separately. Missing registers produce null counts.

A domain starts at **initial**, reaches **defined** when all designs are effective and **implemented** when all controls are effective at a point. **Monitored** requires effective period results throughout the domain. **Continuously improved** additionally requires reviewed improvement evidence for every applicable control. These conservative labels describe the tested scope. They are neither probabilities nor regulatory conclusions.

Trust the operator policy and its local paths, including linked files. Never run policies from an unreviewed checkout. Each input is limited to 16 MiB. Artifact contents are hashed locally, never sent to models or included in the manifest. Records use opaque source keys, sanitized facts, SHA-256 content hashes, metadata digests and an ordered manifest checksum. Verification without a policy checks internal consistency only. With a trusted policy it also rehashes the original files. The manifest cannot choose paths. Protect the original checksums separately. A party able to rewrite both files and hashes can forge a consistent set. Hashes establish neither authenticity nor immutability.

Automatic observations, inferred static data, submissions and reviewer-declared independent verification have distinct labels. Use `independent_reference` with a reviewer only after actual independent verification. Reviewers must verify signatures and evidence quality externally. Retention suppresses expired evidence from new runs. It never deletes original records or old exports. Apply access restrictions and deletion schedules externally. Treat identifiers, hashes, free text and metadata as sensitive even after best-effort redaction.

## Reference scope

The [versioned mapping file](../src/ragguard/governance/frameworks.json) links each selected concept to the official source and records rationale and context. It covers selected NIST AI RMF and generative AI guidance, ISO/IEC 42001 management systems, ISO/IEC 23894 guidance, OWASP LLM08 and an EU AI Act human oversight concept. It does not reproduce standards or claim full coverage. The EU candidate flag requires declared EU jurisdiction, production use, an intended purpose, geographic scope, a deployer role and a high-risk classification. All other contexts remain undetermined. Legal counsel must verify actual applicability, dates, exemptions and relevant national requirements.
