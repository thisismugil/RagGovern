# Configuration reference

A policy file declares integer `version: 1`. The CLI reads `ragguard.yaml` from the invocation directory when present. Use `--config path` to select another file. Passing a project argument selects the scan target. Configuration discovery does not descend into that target. SDK callers select a file explicitly with `RAGGuard.from_config(path)`.

## Precedence and paths

The effective order is built-in defaults, file settings, selected profile, environment settings, then nonempty CLI options. An explicit `--profile` selects the profile ahead of `RAGGUARD_PROFILE`. Nested maps merge recursively. Sequences replace earlier sequences. A disabled rule always wins over an enabled rule. An empty enabled list skips every rule.

File and profile paths resolve against the policy directory. Environment and CLI paths resolve against the invocation directory. The supported environment settings are `RAGGUARD_PROFILE`, `RAGGUARD_PROJECT`, `RAGGUARD_SEVERITY_THRESHOLD` and `RAGGUARD_OUTPUT`. Applications can pass `environment={}` to `from_config` for an isolated policy.

```yaml
version: 1
project: .
include: ["**/*"]
exclude: ["experiments/**", "**/snapshots/**"]
severity_threshold: high
disabled_rules: [RG006]
overrides:
  RG004: {limit: 2048}
  RG005: {limit: 30, severity: high}
logging: {level: WARNING}
profiles:
  ci:
    severity_threshold: medium
    limits: {max_files: 1200}
```

| Setting | Meaning and defaults |
|---|---|
| project | Local project directory, default `.`. |
| role_bindings | Map an exact resolved Python callable name to a component role. Bind only operations you understand. Each match requires a call site. |
| architecture_file | Optional JSON declaration, relative to the selected project root. Both inspect and scan accept a CLI override through `--architecture`. The file must pass ordinary discovery exclusions and limits. |
| include, exclude | Case-sensitive patterns on slash-separated relative paths. Prefix `**/` also permits a root-level match. Wildcards use Python fnmatch semantics, so `*` can span separators. Exclusion takes precedence. |
| enabled_rules, disabled_rules | Optional allowlist and denylist of IDs. The default enables all built-ins. Unknown IDs in the selected policy fail validation. |
| severity_threshold | Lowest severity that produces exit 1. Ordered levels are low, medium, high and critical. Default high. |
| overrides | Per-rule severity and numeric policy limit. RG003, RG004 and RG005 accept positive limits. |
| logging.level | WARNING, INFO or DEBUG. INFO emits an aggregate scan summary to stderr. |
| output | Optional new report path. The parent directory must exist. An existing file produces an input error. It applies to scan only. |
| profiles | Named overrides for the same settings. |
| limits.max_file_bytes | 512,000 bytes per parsed file, maximum 4,000,000. |
| limits.max_total_bytes | 32,000,000 bytes per scan, maximum 256,000,000. |
| limits.max_files | 4,000 inventory entries, maximum 100,000. |
| limits.max_entries | 40,000 directory entries examined, maximum 500,000. |
| limits.max_nodes | 30,000 AST nodes or metadata fields per file, maximum 100,000. |

Validate a policy using `ragguard config validate path/to/ragguard.yaml --profile ci`. The generated machine-readable schema ships in the repository and wheel. [Version 1 JSON Schema](../schemas/ragguard-v1.json)

## Assessment statuses and exit codes

| Rule status | Meaning |
|---|---|
| passed | At least one relevant site satisfied the static criterion and the rule has no unresolved sites or coverage gaps. |
| failed | At least one finding was emitted. The result can also contain unresolved sites. |
| skipped | Policy disabled this rule. |
| error | The rule raised an internal exception. Other rules can still return evidence. |
| not_applicable | Recognized evidence exists in the snapshot, with no applicable sites for this rule. |
| not_assessed | Insufficient evidence, unresolved values or incomplete coverage prevent a conclusion. |

Exit 0 means the command completed below the configured finding threshold. Exit 1 means a finding reached that threshold. Exit 2 means invalid arguments, policy or paths. Exit 3 means an internal failure, including a rule error. Incomplete assessments can exit 0. Consumers requiring coverage should inspect `summary.incomplete`, `results[].status`, unresolved counts and diagnostics. Disabling rules deliberately reduces assessment scope.
