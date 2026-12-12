# Continuous assurance and troubleshooting

The [GitHub Actions](../examples/ci/github.yml), [GitLab](../examples/ci/gitlab.yml), [Azure](../examples/ci/azure.yml) and [generic shell](../examples/ci/check.sh) examples are consumer templates. Use a reviewed wheel until 0.6.0 is published. Supply a protected assurance.yaml based on the [workflow reference](assessment.md). Run from a fresh workspace. Restrict artifact access and retention. SARIF and JUnit can contain filenames and operational metadata. Upload SARIF to a compatible scanner only after review and with narrowly scoped permissions.

Pull requests should run static analysis without trusted plugins or secrets. Never execute a contributor-controlled live adapter, workflow or policy with production credentials. On a trusted release branch replay a reviewed suite and compare against an approved dataset baseline. Use a separate protected job with manual approval for authorized staging checks. Configure a small budget and an exact allowlist, then inspect `ragguard security . --policy security.yaml --active --dry-run` before authorizing a live check. Active mode sends a fixed service query only. Assess synthetic adversarial scenarios by offline replay. Schedule a periodic governance review externally using the reported review date.

Reference environment variable names through `api_key_env` in adapter or model configuration. Inject values only into the authorized step from GitHub environment secrets, protected GitLab variables or Azure secret variables. Disable command tracing. Never store tokens, raw traces or private approvals in version control. Release publishing uses OIDC separately from model credentials.

For prompt changes track the deployed template. For embedding or generation changes record role, identifier and revision. Track lockfiles and a knowledge-base manifest under dependencies and retrieval respectively. Track the approved evaluation file under baseline. See [governance inputs](governance.md). Run `assess --previous` with the earlier full JSON and compare the two runs. Re-evaluate affected controls before approving a new baseline. RagGovern cannot see an uninstrumented change in a hosted vector index.

## Security boundaries

Static assessment parses data without executing the target. Invoke Python with `-P` from trusted tooling environments to avoid importing a checkout by accident. Local report and policy paths must be authorized, including symlink destinations in operator configuration. Inputs are bounded. The unified workflow needs structural security records and rejects summary-only retention. It does not request raw execution traces. Protect reports, IDs, hashes and paths as sensitive. Review untrusted HTML, Markdown and plugin exports in an isolated viewer. The built-in HTML uses escaped content and an offline content policy. There are no telemetry calls.

HTTP uses TLS verification for public destinations, no redirects, no inherited proxy credentials, a checked and pinned address per request, an identity-encoded 8 MiB response ceiling, timeouts and bounded retries. Only explicit loopback targets can use local HTTP. Public hostnames resolving to nonpublic addresses are rejected. Use network egress controls as well. Custom Python, third-party plugins and external provider libraries operate outside this transport boundary. An authorized remote evaluator receives task data. Remove protected material before granting permission.

## Reading results and resolving problems

| Observation | Next step |
| --- | --- |
| Windows blocked the launcher or terminal characters | Use `python -X utf8 -P -m ragguard --help` with the same approved interpreter. Ask the administrator about blocked native dependencies |
| No retrieval metrics | Return documents with stable IDs and add relevance labels. Black-box answers alone do not establish recall |
| Access controls unknown | Supply controlled negative tests and reviewer evidence. Static absence does not prove unauthorized access |
| Unknown control or owner | Check the selected profile and exact control ID. A role in the catalog is distinct from an accountable person or team |
| Baseline incompatible | Check scope, dataset, evaluator versions, selected rules, policy and coverage. Reapprove only after human review |
| Input too large or path already exists | Use bounded suites and new report names. Imported assessment files use the shared 16 MiB limit |
| No network in CI | Use trace replay, a local policy and deterministic metrics. A missing provider is never a passing measurement |

## How the tools fit together

Use retrieval and generation evaluation libraries to design and measure labeled experiments. Observability systems supply runtime traces, timings and distributions. Bandit and pip-audit inspect Python patterns and known dependencies. RagGovern links those inputs to policies, owners, evidence and repeatable gates. Preserve scanner identity when importing external findings. Technical observations cannot establish legal applicability, independent assurance or business acceptance.
