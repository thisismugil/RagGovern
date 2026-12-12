# Implementation decisions

## ADR 001 · Keep the assessment local and provider independent

Stage 1 needs to inspect projects whose dependencies may be missing. The scanner consumes Python source and data formats through standard-library parsers and safe YAML. Provider SDKs remain optional. Integrations contribute sanitized snapshots through explicit Python protocols. This permits static use on an offline checkout and places runtime collection behind a separate interface.

## ADR 002 · Preserve uncertainty in the public data model

Inventory evidence, architecture edges and assessment conclusions have different meanings. Each component records detection status and confidence. Each rule reports an execution status, assessed count and unresolved count. A missing setting can generate a review request. An absent observation alone cannot establish a pass. Thresholds control process exit independently from coverage.

## ADR 003 · Prefer stable, reviewable report identities

Relative paths, lexical scopes, canonical symbols and site ordinals determine fingerprints. Excluding line numbers lets comparisons survive comments and blank lines. Reordering identical sites or moving a file can change identity. Deterministic traversal and declaration ordering permit exact JSON comparisons on identical input.

## ADR 004 · Ship a small installable core

The distribution name is `RagGovern`. The Python import and console command are `ragguard`. Hatchling builds the src-layout package. The wheel includes type information and the policy schema. The source distribution also carries automated tests, benchmarks and documentation. Stage 1 uses the MIT license.

## ADR 005 · Keep security evidence collection explicit

Passive security assessment uses a dedicated rule profile, reusing the static scanner's bounded file reads and parsed inputs. Recorded synthetic case assessment accepts normalized traces. The only live security operation submits a fixed service query with explicit endpoint authorization. Third-party scanners run independently and contribute identifiable findings through JSON imports.

## ADR 006 · Separate business decisions from technical findings

The register derives identities from scope, component and risk family. Business ratings, acceptance and verified closure are human inputs. Controls contribute to residual ratings only with effectiveness evidence or a documented approved assumption. Missing findings alone leave closure unverified.

## ADR 007 · Keep assurance separate from evidence collection

The runner consumes versioned local reports. A policy is an operator-authorized list of inputs and typed predicates. It cannot dispatch live requests. Store document digests and decisions, leave original files under organizational custody and rehash only operator-authorized locations. Treat signatures, authority and sample representativeness as human review questions. Exceptions affect the deployment gate only. Period testing requires distinct dated evidence and a bounded review gap.
